//! Gateway paths of `main.rs` driven as an agent, web, access or the
//! supervisor meet them: access failures, missions checked locally or by
//! access, envelope modes, opens and discoveries refused, IPC updates.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::mcp_fix_e2e_tests::{
    E2e, decide, deliver_open_with_vault, e2e_session, first_hitl_call, hitl_constraint,
    hitl_session, mint_open_token, open_message, refusing_lease_recording_at,
    scripted_access_guard, token_key,
};
use crate::test_support::wait_until;
use crate::test_upstream::{FakeUpstream, Mode};
use shared::messages::{AccessRequest, AccessResponse};
use std::os::fd::OwnedFd;
use std::sync::atomic::AtomicUsize;

// ---- helpers -------------------------------------------------------------

/// An audit whose WORM pipe is gone: every security event is refused.
fn worm_refusing_audit() -> McpAudit {
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    McpAudit::from_env(None).with_audit_tx(tx)
}

/// A recording that refuses every line (the lease is refused).
fn refusing(e: &E2e) -> McpAudit {
    McpAudit::with_recording(refusing_lease_recording_at(e.dir.clone()))
}

fn insert(state: &GatewayState, sess: Session) {
    let mut g = state.lock_inner();
    g.by_hash
        .insert(sess.vbw_hash.clone(), sess.session_id.clone());
    g.sessions.insert(sess.session_id.clone(), sess);
}

/// Two literal `echo` steps, `a` then `b`.
fn two_step_echo(sid: &str) -> mandate::MandateState {
    let contract = mandate::parse_contract(&json!({
        "approval": "mission",
        "edges": [],
        "steps": [
            { "step_id": "1", "operation": "echo", "intent": "Echo the first sealed message",
              "mode": "literal", "arguments": { "msg": "a" } },
            { "step_id": "2", "operation": "echo", "intent": "Echo the second sealed message",
              "mode": "literal", "arguments": { "msg": "b" } }
        ]
    }))
    .unwrap();
    mandate::seal_mandate("m-two", sid, "asset-e2e", &contract, unix_now()).unwrap()
}

/// A visit with a two-step mission checked by the proxy itself.
async fn local_mission() -> E2e {
    E2e::start_with(Mode::default(), |s| {
        s.mandate = Some(two_step_echo(&s.session_id));
    })
    .await
}

/// A visit with a two-step mission whose steps access checks, answering
/// every `CheckStepAuthorized` with `answer`.
async fn access_mission(answer: AccessResponse) -> E2e {
    let mut e = local_mission().await;
    e.state.access_guard = Some(scripted_access_guard(move |req| match req {
        AccessRequest::CheckStepAuthorized { .. } => answer.clone(),
        _ => AccessResponse::McpMandateAck,
    }));
    e
}

/// An AccessGuard over pipes whose access end does what `stub` does with
/// them, counting into `metrics`.
fn guard_with_stub(
    metrics: Arc<McpAccessMetrics>,
    stub: impl FnOnce(IpcChannel) + Send + 'static,
) -> Arc<AccessGuard> {
    let mut to_proxy = [0; 2];
    let mut to_access = [0; 2];
    // SAFETY: fresh pipes owned by this test.
    unsafe {
        assert_eq!(libc::pipe(to_proxy.as_mut_ptr()), 0);
        assert_eq!(libc::pipe(to_access.as_mut_ptr()), 0);
    }
    let wiring = AccessGuard::from_fds(PROTOCOL_MCP, metrics, to_proxy[0], to_access[1]).unwrap();
    // SAFETY: the stub owns the other pipe ends.
    let access = unsafe { IpcChannel::from_raw_fds(to_access[0], to_proxy[1]) };
    std::thread::spawn(move || stub(access));
    let _handle = wiring.guard.spawn_dispatcher();
    wiring.guard
}

/// An open of `sid` whose brokered FD is `fd`, refused or not.
async fn open_on(
    state: &GatewayState,
    guard: Arc<AccessGuard>,
    fd: OwnedFd,
    msg: Message,
) -> (bool, Option<String>) {
    match deliver_open_with_vault(state, fd, guard, msg, None).await {
        Message::McpSessionOpened { success, error, .. } => (success, error),
        other => panic!("expected McpSessionOpened, got {other:?}"),
    }
}

fn some_fd() -> OwnedFd {
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    a.into()
}

// ---- access ----------------------------------------------------------------

/// access never answers: the open is refused once the RBAC re-check
/// times out, and the timeout is counted.
#[tokio::test(start_paused = true)]
async fn an_access_that_never_answers_refuses_the_open_and_counts_a_timeout() {
    token_key();
    let metrics = Arc::new(McpAccessMetrics::new());
    let (keep_tx, keep_rx) = std::sync::mpsc::channel::<()>();
    let guard = guard_with_stub(Arc::clone(&metrics), move |access| {
        // Read the request, never answer; hold the pipes open.
        let _ = access.recv();
        let _ = keep_rx.recv();
    });
    let sid = "s-access-silent".to_string();
    let msg = open_message(
        4443,
        None,
        sid.clone(),
        mint_open_token(&sid, 4443),
        "direct",
        false,
        "{}",
    );
    let state = GatewayState::new(McpAudit::from_env(None).attach_blackhole(), None);
    let (ok, error) = open_on(&state, guard, some_fd(), msg).await;
    assert!(!ok);
    assert_eq!(error.as_deref(), Some("Access denied"));
    assert_eq!(metrics.timeout.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.granted.load(Ordering::Relaxed), 0);
    assert!(!state.lock_inner().sessions.contains_key(&sid));
    drop(keep_tx);
}

/// access is gone (its pipes closed): the open is refused and counted as
/// an IPC error, not as a grant.
#[tokio::test]
async fn a_dead_access_refuses_the_open_and_counts_an_ipc_error() {
    token_key();
    let metrics = Arc::new(McpAccessMetrics::new());
    let guard = guard_with_stub(Arc::clone(&metrics), drop);
    let sid = "s-access-dead".to_string();
    let msg = open_message(
        4443,
        None,
        sid.clone(),
        mint_open_token(&sid, 4443),
        "direct",
        false,
        "{}",
    );
    let state = GatewayState::new(McpAudit::from_env(None).attach_blackhole(), None);
    let (ok, error) = open_on(&state, guard, some_fd(), msg).await;
    assert!(!ok);
    assert_eq!(error.as_deref(), Some("Access denied"));
    assert_eq!(metrics.ipc_error.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.granted.load(Ordering::Relaxed), 0);
}

/// A visit cut by web has its mission cleared at access too.
#[tokio::test]
async fn a_terminated_visit_clears_its_mission_at_access() {
    let mut e = local_mission().await;
    let cleared = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&cleared);
    let guard = scripted_access_guard(move |req| {
        if let AccessRequest::ClearMcpMandate { session_id } = req {
            seen.lock().unwrap().push(session_id.clone());
        }
        AccessResponse::McpMandateAck
    });
    e.state.access_guard = Some(Arc::clone(&guard));
    handle_mcp_session_terminate(
        &e.state,
        Message::McpSessionTerminate {
            request_id: 1,
            session_id: e.sid.clone(),
            reason: "admin_terminate".into(),
        },
    );
    wait_until("access is told to clear the mission", || {
        cleared.lock().unwrap().contains(&e.sid)
    })
    .await;
    // The same pipe answers in order: once this one is answered, so is
    // the clear sent before it.
    guard.clear_mcp_mandate("s-flush").await;
    assert!(e.state.lock_inner().sessions[&e.sid].terminated);
}

/// access refuses to seal an approved plan: the decision still stands at
/// the proxy, but no step of it runs, since access holds no mission to
/// check it against.
#[tokio::test]
async fn an_approved_plan_access_refuses_to_seal_runs_no_step() {
    let mut e = hitl_session(true).await;
    let seals = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&seals);
    let cleared = Arc::new(AtomicUsize::new(0));
    let clears = Arc::clone(&cleared);
    e.state.access_guard = Some(scripted_access_guard(move |req| match req {
        AccessRequest::ClearMcpMandate { .. } => {
            clears.fetch_add(1, Ordering::SeqCst);
            AccessResponse::McpMandateAck
        }
        AccessRequest::SealMcpMandate { .. } => {
            seen.fetch_add(1, Ordering::SeqCst);
            AccessResponse::McpMandateSealDenied {
                reason: "store down".into(),
            }
        }
        AccessRequest::CheckStepAuthorized { .. } => AccessResponse::McpCheckStepDenied {
            reason: "no_mandate".into(),
        },
        _ => AccessResponse::McpMandateAck,
    }));
    let pid = first_hitl_call(
        &mut e,
        json!({"msg": "seal-ok", "vauban": crate::mcp_fix_e2e_tests::echo_mission("Seal the echo while access is down.")}),
    )
    .await;
    decide(&e, &pid, "approve", "admin-e2e").await;
    assert_eq!(seals.load(Ordering::SeqCst), 1, "access was asked to seal");
    assert_eq!(
        cleared.load(Ordering::SeqCst),
        1,
        "what it may hold is gone"
    );
    // The mission did not start: its plan waits again, on record, and the
    // agent's call is no drift.
    let (_, out) = e.call("echo", json!({"msg": "seal-ok"})).await;
    assert_eq!(out["error"]["code"], rpc_codes::APPROVAL_REQUIRED, "{out}");
    assert_eq!(out["error"]["data"]["pending_id"], pid.as_str(), "{out}");
    assert_eq!(e.up.tool_calls(), 0);
    assert!(
        e.jsonl().iter().any(
            |v| v["event"] == "mcp_hitl_decided_not_applied" && v["pending_id"] == pid.as_str()
        )
    );
    {
        let g = e.state.lock_inner();
        assert!(g.sessions[&e.sid].mandate.is_none() && !g.sessions[&e.sid].terminated);
    }
    // The supervisor approves it again: sealed again.
    decide(&e, &pid, "approve", "admin-e2e").await;
    assert_eq!(seals.load(Ordering::SeqCst), 2);
}

/// While access refuses to seal a plan, the audit pipe breaks or another
/// mission starts: the plan still waits for a decision again, and a
/// mission that is not its own is left alone.
#[tokio::test]
async fn a_plan_not_sealed_waits_again_whatever_happens_meanwhile() {
    for audit_breaks in [true, false] {
        let mut e = hitl_session(true).await;
        let gate = Arc::new(std::sync::Mutex::new(None::<mpsc::Receiver<Message>>));
        let (state, sid, held) = (e.state.clone(), e.sid.clone(), Arc::clone(&gate));
        e.state.access_guard = Some(scripted_access_guard(move |req| match req {
            AccessRequest::SealMcpMandate { .. } => {
                if audit_breaks {
                    drop(held.lock().unwrap().take());
                } else {
                    let mut g = state.lock_inner();
                    g.sessions.get_mut(&sid).unwrap().mandate = Some(two_step_echo(&sid));
                }
                AccessResponse::McpMandateSealDenied {
                    reason: "store down".into(),
                }
            }
            _ => AccessResponse::McpMandateAck,
        }));
        let pid = first_hitl_call(
            &mut e,
            json!({"msg": "seal-ok", "vauban": crate::mcp_fix_e2e_tests::echo_mission("Seal the echo while access is down.")}),
        )
        .await;
        let (tx, rx) = mpsc::channel(64);
        e.state.audit = e.state.audit.clone().with_audit_tx(tx);
        *gate.lock().unwrap() = Some(rx);
        decide(&e, &pid, "approve", "admin-e2e").await;
        assert_eq!(
            crate::mcp_fix_e2e_tests::pending_status(&e, &pid),
            Some(visit_policy::HitlStatus::Pending),
            "audit breaks: {audit_breaks}"
        );
        let mission = e.state.lock_inner().sessions[&e.sid]
            .mandate
            .as_ref()
            .map(|m| m.mandate_id.clone());
        assert_eq!(mission.as_deref(), (!audit_breaks).then_some("m-two"));
        assert!(e.jsonl().iter().any(|v| {
            v["event"] == "mcp_hitl_decided_not_applied" && v["pending_id"] == pid.as_str()
        }));
        assert_eq!(e.up.tool_calls(), 0);
    }
}

/// The visit is gone when access refuses to seal its plan: nothing is left
/// to put back, and the decision is still corrected on record.
#[tokio::test]
async fn a_plan_not_sealed_for_a_visit_gone_is_corrected_on_record() {
    let mut e = hitl_session(true).await;
    let (state, sid) = (e.state.clone(), e.sid.clone());
    e.state.access_guard = Some(scripted_access_guard(move |req| match req {
        AccessRequest::SealMcpMandate { .. } => {
            state.lock_inner().sessions.remove(&sid);
            AccessResponse::McpMandateSealDenied {
                reason: "store down".into(),
            }
        }
        _ => AccessResponse::McpMandateAck,
    }));
    let pid = first_hitl_call(
        &mut e,
        json!({"msg": "seal-ok", "vauban": crate::mcp_fix_e2e_tests::echo_mission("Seal the echo while access is down.")}),
    )
    .await;
    decide(&e, &pid, "approve", "admin-e2e").await;
    assert!(!e.state.lock_inner().sessions.contains_key(&e.sid));
    assert!(
        e.jsonl().iter().any(
            |v| v["event"] == "mcp_hitl_decided_not_applied" && v["pending_id"] == pid.as_str()
        )
    );
    assert_eq!(e.up.tool_calls(), 0);
}

// ---- envelope ----------------------------------------------------------------

/// Alert mode lets the call run even when the WORM refuses the alert.
#[tokio::test]
async fn an_alert_the_worm_refuses_still_lets_the_call_run() {
    let state = GatewayState::new(worm_refusing_audit(), None);
    let mut sess = e2e_session("s-alert-refused", "vbw_alert_refused");
    sess.envelope_max = 1;
    sess.on_exceed = "alert".into();
    insert(&state, sess.clone_snapshot());
    assert!(check_envelope(&state, &mut sess).await.is_none());
    assert!(
        check_envelope(&state, &mut sess).await.is_none(),
        "over: alert only"
    );
    assert!(state.last_alert("s-alert-refused") > 0.0, "alert taken");
}

/// Suspend mode: the call over the envelope suspends the visit, the
/// agent reads `session_suspended`, web is told, the JSONL says so.
#[tokio::test]
async fn the_call_over_a_suspend_envelope_suspends_the_visit() {
    let mut e = E2e::start_with(Mode::default(), |s| {
        s.envelope_max = 1;
        s.on_exceed = "suspend".into();
    })
    .await;
    let (_, first) = e.call("echo", json!({"msg": 1})).await;
    assert!(first.get("result").is_some(), "{first}");
    let (_, out) = e.call("echo", json!({"msg": 2})).await;
    assert_eq!(out["error"]["code"], rpc_codes::SESSION_SUSPENDED, "{out}");
    assert_eq!(out["error"]["message"], "session_suspended");
    assert_eq!(out["id"], 7);
    assert_eq!(e.up.tool_calls(), 1);
    assert!(e.state.lock_inner().sessions[&e.sid].suspended);
    let ev = e.tool_events();
    let last = ev.last().unwrap();
    assert_eq!(last["decision"], "suspended", "{last}");
    assert_eq!(last["reason_code"], "session_suspended", "{last}");
    let mut told = false;
    while let Ok(m) = e.web_rx.try_recv() {
        if let Message::McpSessionStateNotify { status, .. } = m {
            told |= status == "suspended";
        }
    }
    assert!(told, "web must be told the visit is suspended");
}

/// A suspension the WORM refuses is not applied: the agent reads
/// `recording_sync_failed` and the visit stays running.
#[tokio::test]
async fn a_suspension_the_worm_refuses_is_not_applied() {
    let state = GatewayState::new(worm_refusing_audit(), None);
    let mut sess = e2e_session("s-suspend-refused", "vbw_suspend_refused");
    sess.envelope_max = 1;
    sess.on_exceed = "suspend".into();
    insert(&state, sess.clone_snapshot());
    assert!(check_envelope(&state, &mut sess).await.is_none());
    let err = check_envelope(&state, &mut sess).await.unwrap();
    assert_eq!(err["error"]["code"], rpc_codes::UPSTREAM_OR_RECORDING);
    assert_eq!(err["error"]["message"], "recording_sync_failed");
    assert!(!state.lock_inner().sessions["s-suspend-refused"].suspended);
    assert!(!sess.suspended);
}

// ---- missions checked by access ----------------------------------------------

/// Every answer of the access PDP is recorded before it is sent: one the
/// recording refuses is `recording_sync_failed`, never the answer.
#[tokio::test]
async fn pdp_answers_the_recording_refuses_are_recording_sync_failed() {
    let cached = json!({"jsonrpc": "2.0", "id": 0, "result": {"content": []}}).to_string();
    for answer in [
        AccessResponse::McpCheckStepReplay {
            step_id: "1".into(),
            cached_json: cached,
        },
        AccessResponse::McpCheckStepDenied {
            reason: "no_mandate".into(),
        },
        AccessResponse::McpCheckStepDenied {
            reason: "mission_expired".into(),
        },
        AccessResponse::McpCheckStepDenied {
            reason: "step_not_in_contract".into(),
        },
    ] {
        let mut e = access_mission(answer.clone()).await;
        e.state.audit = refusing(&e);
        let (_, out) = e.call("echo", json!({"msg": "a"})).await;
        assert_eq!(
            out["error"]["code"],
            rpc_codes::UPSTREAM_OR_RECORDING,
            "{answer:?}: {out}"
        );
        assert_eq!(
            out["error"]["message"], "recording_sync_failed",
            "{answer:?}: {out}"
        );
        assert_eq!(e.up.tool_calls(), 0);
    }
}

/// access says the call left the sealed perimeter: the agent reads
/// `mandate_step_denied` with the mission's ids, the visit is cut and web
/// gets the drift notice.
#[tokio::test]
async fn a_pdp_perimeter_drift_cuts_the_visit() {
    let mut e = access_mission(AccessResponse::McpCheckStepDenied {
        reason: "step_not_in_contract".into(),
    })
    .await;
    let (_, out) = e.call("echo", json!({"msg": "z"})).await;
    assert_eq!(
        out["error"]["code"],
        mandate::ERR_MANDATE_STEP_DENIED,
        "{out}"
    );
    assert_eq!(out["error"]["message"], "mandate_step_denied");
    assert_eq!(out["error"]["data"]["reason"], "step_not_in_contract");
    assert_eq!(out["error"]["data"]["mandate_id"], "m-two");
    assert_eq!(e.up.tool_calls(), 0);
    assert!(e.state.lock_inner().sessions[&e.sid].terminated);
    let mut drift = false;
    while let Ok(m) = e.web_rx.try_recv() {
        drift |= matches!(m, Message::McpMandateDriftNotify { .. });
    }
    assert!(drift, "web must get the drift notice");
}

// ---- missions checked by the proxy -------------------------------------------

/// A step already answered is answered again from the cache, under the
/// new call's id: the server never runs it twice.
#[tokio::test]
async fn a_repeated_step_is_answered_from_the_cache() {
    let e = local_mission().await;
    let (_, first) = e.call("echo", json!({"msg": "a"})).await;
    assert!(first.get("result").is_some(), "{first}");
    assert_eq!(e.up.tool_calls(), 1);
    let (_, again) = e
        .send(json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                     "params": {"name": "echo", "arguments": {"msg": "a"}}}))
        .await;
    assert_eq!(again["id"], 99, "{again}");
    assert_eq!(again["result"], first["result"]);
    assert_eq!(e.up.tool_calls(), 1, "a replay never reaches the server");
    let ev = e.tool_events();
    assert_eq!(ev.last().unwrap()["decision"], "mandate_replay");
}

/// Every answer of the local mission check is recorded before it is
/// sent: a replay, an expiry or a denial the recording refuses is
/// `recording_sync_failed`.
#[tokio::test]
async fn local_mission_answers_the_recording_refuses_are_recording_sync_failed() {
    // Replay.
    let mut e = local_mission().await;
    let (_, first) = e.call("echo", json!({"msg": "a"})).await;
    assert!(first.get("result").is_some(), "{first}");
    e.state.audit = refusing(&e);
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(out["error"]["message"], "recording_sync_failed", "{out}");
    assert_eq!(e.up.tool_calls(), 1);

    // Expired.
    let mut e = local_mission().await;
    e.state
        .lock_inner()
        .sessions
        .get_mut(&e.sid)
        .unwrap()
        .mandate
        .as_mut()
        .unwrap()
        .expires_at = 0.0;
    e.state.audit = refusing(&e);
    let (_, out) = e.call("echo", json!({"msg": "a"})).await;
    assert_eq!(out["error"]["message"], "recording_sync_failed", "{out}");
    assert!(e.state.lock_inner().sessions[&e.sid].mandate.is_none());

    // Denied (off the contract).
    let mut e = local_mission().await;
    e.state.audit = refusing(&e);
    let (_, out) = e.call("echo", json!({"msg": "off"})).await;
    assert_eq!(out["error"]["message"], "recording_sync_failed", "{out}");
    assert_eq!(e.up.tool_calls(), 0);
}

// ---- approved plan tickets -------------------------------------------------

/// A visit whose `echo` needs a plan, with an Approved plan ticket `p-1`
/// for `echo {"msg": "seal-ok"}` and `mandate` as its mission.
async fn approved_ticket(mandate: mandate::MandateState) -> E2e {
    let args = json!({"msg": "seal-ok"});
    E2e::start_with(Mode::default(), move |s| {
        s.tool_constraints
            .insert("echo".into(), hitl_constraint(true));
        s.hitl_pendings.insert(
            "p-1".into(),
            HitlPending {
                pending_id: "p-1".into(),
                tool: "echo".into(),
                args_blake3: args_blake3(Some(&args)),
                expires_at: unix_now() + 600.0,
                status: HitlStatus::Approved,
                plan_contract_json: mandate.contract_json.clone(),
                plan_story_json: String::new(),
                mandate_id: mandate.mandate_id.clone(),
                sealed_digest: mandate.sealed_digest.clone(),
            },
        );
        s.mandate = Some(mandate);
    })
    .await
}

fn seal_ok_mission(sid: &str) -> mandate::MandateState {
    let contract = mandate::parse_contract(
        &crate::mcp_fix_e2e_tests::echo_mission("Seal the echo once.")["contract"],
    )
    .unwrap();
    mandate::seal_mandate("m-ticket", sid, "asset-e2e", &contract, unix_now()).unwrap()
}

async fn call_with_ticket(e: &E2e) -> Value {
    e.send(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                  "params": {"name": "echo", "arguments": {"msg": "seal-ok"},
                             "_meta": {"vauban": {"pending_id": "p-1"}}}}))
        .await
        .1
}

/// The approved plan's mission was interrupted (a step whose result is
/// unknown): its ticket runs nothing, the agent reads the reason.
#[tokio::test]
async fn an_interrupted_missions_ticket_runs_nothing() {
    let mut m = seal_ok_mission("s-int");
    m.interrupted = Some("1".into());
    let e = approved_ticket(m).await;
    let out = call_with_ticket(&e).await;
    assert_eq!(
        out["error"]["code"],
        mandate::ERR_MANDATE_STEP_DENIED,
        "{out}"
    );
    assert_eq!(
        out["error"]["data"]["reason"], "mission_interrupted",
        "{out}"
    );
    assert_eq!(e.up.tool_calls(), 0);
    assert!(
        !e.state.lock_inner().sessions[&e.sid].terminated,
        "not a drift"
    );
}

/// The approved plan's steps are all spent without an answer to replay
/// (access ran them): its ticket used again runs nothing and is no drift,
/// the agent is asked for a new plan at once, and not to send the same call
/// again without end.
#[tokio::test]
async fn attack_a_spent_missions_ticket_runs_nothing_and_is_no_drift() {
    let mut m = seal_ok_mission("s-spent");
    for s in &mut m.steps {
        s.consumed = true;
    }
    let mut e = approved_ticket(m).await;
    let out = call_with_ticket(&e).await;
    assert_eq!(
        out["error"]["data"]["reason"], "require_plan_story_for_human",
        "{out}"
    );
    let (_, out) = e.call("echo", json!({"msg": "seal-ok"})).await;
    assert_eq!(
        out["error"]["data"]["reason"], "require_plan_story_for_human",
        "{out}"
    );
    assert_eq!(e.up.tool_calls(), 0);
    assert!(!e.state.lock_inner().sessions[&e.sid].terminated);
    while let Ok(m) = e.web_rx.try_recv() {
        assert!(!matches!(m, Message::McpMandateDriftNotify { .. }), "{m:?}");
    }
}

/// A hundred policy refusals: the visit is one refusal short of the flood.
async fn hundred_policy_refusals(e: &E2e) {
    e.state
        .lock_inner()
        .sessions
        .get_mut(&e.sid)
        .unwrap()
        .envelope_max = 10_000;
    for i in 0..crate::refusal_flood::REFUSAL_FLOOD_MAX {
        let (_, out) = e.call("not_granted_tool", json!({ "i": i })).await;
        assert_eq!(out["error"]["message"], "tool_not_allowed", "{out}");
    }
    let g = e.state.lock_inner();
    let sess = &g.sessions[&e.sid];
    assert!(!sess.terminated);
    assert_eq!(
        sess.policy_refusals.len(),
        crate::refusal_flood::REFUSAL_FLOOD_MAX
    );
}

/// A perimeter drift right after a hundred policy refusals, through each
/// way a drift is found (access's check, the proxy's own check, the ticket
/// of a plan that does not hold the call): web gets the drift notice alone, while the visit is
/// still live for it, so web applies the drift sanction (group, key,
/// decision). The flood never ends the visit first: a drift has its own,
/// stronger sanction and never counts towards the flood.
#[tokio::test]
async fn a_perimeter_drift_after_a_hundred_refusals_is_never_a_refusal_flood() {
    let mut other = seal_ok_mission("s-other-flood");
    for s in &mut other.steps {
        s.args_digest = args_blake3(Some(&json!({"msg": "another call"})));
    }
    let cases = [
        (
            "access",
            access_mission(AccessResponse::McpCheckStepDenied {
                reason: "step_not_in_contract".into(),
            })
            .await,
        ),
        ("proxy", local_mission().await),
        ("ticket", approved_ticket(other).await),
    ];
    for (case, mut e) in cases {
        hundred_policy_refusals(&e).await;
        let out = if case == "ticket" {
            call_with_ticket(&e).await
        } else {
            e.call("echo", json!({"msg": "outside the mission"}))
                .await
                .1
        };
        assert_eq!(
            out["error"]["code"],
            mandate::ERR_MANDATE_STEP_DENIED,
            "{case}: {out}"
        );
        assert!(
            mandate::is_perimeter_drift(out["error"]["data"]["reason"].as_str().unwrap()),
            "{case}: {out}"
        );
        let mut notices = Vec::new();
        while let Ok(m) = e.web_rx.try_recv() {
            match m {
                Message::McpMandateDriftNotify { .. } => notices.push("drift".to_string()),
                Message::McpSessionStateNotify { reason, .. } => notices.push(reason),
                _ => {}
            }
        }
        assert_eq!(notices, ["drift"], "{case}: the drift alone reaches web");
        let (terminated, close) = {
            let g = e.state.lock_inner();
            let sess = &g.sessions[&e.sid];
            (sess.terminated, sess.close_message.clone())
        };
        assert!(terminated, "{case}");
        assert_ne!(
            close.as_deref(),
            Some(crate::refusal_flood::REFUSAL_FLOOD_SENTENCE),
            "{case}"
        );
        let end = crate::test_support::wait_for("session_end", || {
            e.jsonl().into_iter().find(|v| v["event"] == "session_end")
        })
        .await;
        assert_eq!(end["reason"], "mandate_drift", "{case}");
    }
}

/// What a call reads when, while it waits on the record of an expired
/// pending (the one `.await` between the mission check and the ticket
/// lookup), its plan is approved and `mission` becomes the visit's.
async fn ticket_racing(mission: mandate::MandateState) -> Value {
    let (tx, mut rx) = mpsc::channel(1);
    tx.try_send(Message::McpProxyReady).unwrap();
    let audit = McpAudit::from_env(None).with_audit_tx(tx);
    audit.set_worm_send_timeout(Duration::from_secs(60));
    let state = GatewayState::new(audit, None);
    let args = json!({"msg": "seal-ok"});
    let mut sess = e2e_session("s-race", "vbw_race");
    let pending = HitlPending {
        pending_id: "p-1".into(),
        tool: "echo".into(),
        args_blake3: args_blake3(Some(&args)),
        expires_at: unix_now() + 600.0,
        status: HitlStatus::Pending,
        plan_contract_json: seal_ok_mission("s-race").contract_json,
        plan_story_json: String::new(),
        mandate_id: "m-ticket".into(),
        sealed_digest: String::new(),
    };
    let expired = HitlPending {
        pending_id: "p-old".into(),
        expires_at: unix_now() - 1.0,
        ..pending.clone()
    };
    sess.hitl_pendings.insert("p-1".into(), pending);
    sess.hitl_pendings.insert("p-old".into(), expired);
    insert(&state, sess.clone_snapshot());
    let call = {
        let (state, args) = (state.clone(), args.clone());
        tokio::spawn(async move {
            handle_hitl_tools_call(
                &state,
                &sess,
                &json!(1),
                "echo",
                Some(&args),
                &json!({}),
                Some("p-1"),
                true,
            )
            .await
        })
    };
    wait_until("the call records the expired pending", || {
        !state.lock_inner().sessions["s-race"]
            .hitl_pendings
            .contains_key("p-old")
    })
    .await;
    {
        let mut g = state.lock_inner();
        let live = g.sessions.get_mut("s-race").unwrap();
        let p = live.hitl_pendings.get_mut("p-1").unwrap();
        p.status = HitlStatus::Approved;
        live.mandate = Some(mission);
    }
    rx.recv().await.unwrap();
    rx.recv().await.unwrap();
    let resp = call.await.unwrap().unwrap_err();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert!(!state.lock_inner().sessions["s-race"].terminated);
    v
}

/// The first step of `m` is allowed and in flight.
fn first_step_runs(m: &mut mandate::MandateState) {
    let args = json!({"msg": "seal-ok"});
    let mandate::CheckStepOutcome::Allow { .. } = mandate::check_step(m, "echo", Some(&args))
    else {
        panic!("the step runs once");
    };
}

/// Battle: a step of the new mission is in flight. The ticket waits its turn
/// (`upstream_or_recording_sync`, retry), it does not count as a drift.
#[tokio::test]
async fn battle_a_ticket_racing_a_step_in_flight_waits_its_turn() {
    let mut m = seal_ok_mission("s-race");
    first_step_runs(&mut m);
    let v = ticket_racing(m).await;
    assert_eq!(v["error"]["code"], rpc_codes::UPSTREAM_OR_RECORDING, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "step_inflight", "{v}");
}

/// Attack: that step is already answered, and the mission has another one to
/// run. The ticket gives the answer kept: the step never runs twice.
#[tokio::test]
async fn attack_an_answered_step_of_a_running_mission_never_runs_twice() {
    let mut plan = crate::mcp_fix_e2e_tests::echo_mission("Echo twice.")["contract"].clone();
    let mut second = plan["steps"][0].clone();
    second["step_id"] = json!("2");
    second["arguments"] = json!({"msg": "later"});
    plan["steps"].as_array_mut().unwrap().push(second);
    let contract = mandate::parse_contract(&plan).unwrap();
    let sealed = mandate::seal_mandate("m-ticket", "s-race", "asset-e2e", &contract, unix_now());
    let mut m = sealed.unwrap();
    first_step_runs(&mut m);
    let digest = m.inflight.clone().unwrap().1;
    let kept = json!({"jsonrpc": "2.0", "id": 9, "result": {"kept": true}});
    mandate::settle_step(&mut m, &digest, mandate::StepOutcome::Committed(kept));
    let v = ticket_racing(m).await;
    assert_eq!(
        (&v["id"], &v["result"]["kept"]),
        (&json!(1), &json!(true)),
        "{v}"
    );
}

// ---- relay -----------------------------------------------------------------

/// A server error status (5xx) with a JSON-RPC body reaches the agent as
/// HTTP 200: the JSON-RPC body carries the error, not the transport.
#[tokio::test]
async fn a_server_error_status_reaches_the_agent_as_200() {
    let mut mode = Mode::default();
    mode.reply_status.insert("tools/call".into(), 500);
    mode.raw_replies.insert(
        "tools/call".into(),
        json!({"jsonrpc": "2.0", "id": 7, "error": {"code": -32603, "message": "boom"}}),
    );
    let e = E2e::start(mode).await;
    let (st, out) = e.call("echo", json!({"msg": "x"})).await;
    assert_eq!(st, StatusCode::OK, "{out}");
    assert_eq!(out["error"]["message"], "boom", "{out}");
}

// ---- IPC from web ------------------------------------------------------------

/// An update cannot switch a visit to `suspend` without a way to resume
/// it, nor to a mode that does not exist: the mode in force stays.
#[tokio::test]
async fn an_update_never_sets_an_unresumable_or_unknown_envelope_mode() {
    let state = GatewayState::new(McpAudit::from_env(None).attach_blackhole(), None);
    insert(&state, e2e_session("s-upd", "vbw_upd"));
    for mode in ["suspend", "explode"] {
        handle_mcp_session_update(
            &state,
            Message::McpSessionUpdate {
                request_id: 1,
                session_id: "s-upd".into(),
                allowed_tools: None,
                tool_constraints_json: String::new(),
                envelope_max_calls: 100,
                envelope_window_seconds: 60,
                envelope_on_exceed: mode.into(),
                expires_at: None,
            },
        )
        .await;
        assert_eq!(
            state.lock_inner().sessions["s-upd"].on_exceed,
            "throttle",
            "{mode}"
        );
    }
}

/// A widening update is still narrowed when the WORM refuses to record
/// the attempt.
#[tokio::test]
async fn a_widening_the_worm_refuses_is_still_narrowed() {
    let state = GatewayState::new(worm_refusing_audit(), None);
    insert(&state, e2e_session("s-widen", "vbw_widen"));
    handle_mcp_session_update(
        &state,
        Message::McpSessionUpdate {
            request_id: 1,
            session_id: "s-widen".into(),
            allowed_tools: Some(vec!["echo".into(), "rm_rf".into()]),
            tool_constraints_json: String::new(),
            envelope_max_calls: 100,
            envelope_window_seconds: 60,
            envelope_on_exceed: String::new(),
            expires_at: None,
        },
    )
    .await;
    assert_eq!(
        state.lock_inner().sessions["s-widen"].allowed_tools,
        Some(vec!["echo".to_string()])
    );
}

/// Each visit handler handed another kind of message does nothing.
#[tokio::test]
async fn visit_handlers_ignore_other_messages() {
    let state = GatewayState::new(McpAudit::from_env(None).attach_blackhole(), None);
    let mut sess = e2e_session("s-other", "vbw_other");
    sess.suspended = true;
    insert(&state, sess);
    let other = || Message::McpProxyReady;
    handle_mcp_session_update(&state, other()).await;
    handle_mcp_session_terminate(&state, other());
    handle_mcp_session_suspend(&state, other()).await;
    handle_mcp_session_resume(&state, other()).await;
    handle_mcp_hitl_decision(&state, other()).await;
    let audit = McpAudit::from_env(None).attach_blackhole();
    assert!(
        handle_mcp_discover(&GatewayState::new(audit, None), None, None, other())
            .await
            .is_none()
    );
    let g = state.lock_inner();
    let s = &g.sessions["s-other"];
    assert!(!s.terminated);
    assert!(s.suspended);
}

/// Web reads no more, though its own end still writes: what the proxy tells
/// it is lost, so the loop ends, for both to be started again. A message too
/// large for the pipe is only dropped: the next one arrives.
#[tokio::test]
async fn a_message_web_cannot_be_told_ends_the_loop_unless_it_is_too_large() {
    use std::os::fd::{BorrowedFd, IntoRawFd};
    let notice = |reason: String| Message::McpSessionStateNotify {
        session_id: "s".into(),
        status: "suspended".into(),
        reason,
    };
    let again = |fd: i32| {
        // SAFETY: the channel that owns `fd` is alive during the copy.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        fd.try_clone_to_owned().unwrap().into_raw_fd()
    };
    let (reads, web_writes) = IpcChannel::pair().unwrap();
    let (writes, web_reads) = IpcChannel::pair().unwrap();
    // SAFETY: both descriptors were just made for this channel.
    let leaf =
        unsafe { IpcChannel::from_raw_fds(again(reads.read_fd()), again(writes.write_fd())) };
    let state = GatewayState::new(McpAudit::from_env(None).attach_blackhole(), None);
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let (notify_tx, notify_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(web_ipc_loop(
        leaf,
        shutdown_rx,
        state,
        None,
        None,
        None,
        notify_rx,
    ));
    let too_large = "x".repeat(shared::ipc::MAX_MESSAGE_SIZE);
    notify_tx.send(notice(too_large)).unwrap();
    notify_tx.send(notice("envelope".into())).unwrap();
    let heard = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match web_reads.try_recv() {
                Ok(Message::McpSessionStateNotify { reason, .. }) => return reason,
                Ok(Message::McpProxyReady) => {}
                Ok(other) => panic!("{other:?}"),
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    });
    assert_eq!(heard.await.expect("the next one arrives"), "envelope");
    assert!(!task.is_finished());

    drop(web_reads);
    notify_tx.send(notice("envelope".into())).unwrap();
    let code = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the loop ends")
        .unwrap();
    assert_eq!(code, ExitCode::from(EXIT_CODE_RESPAWN as u8));
    drop((reads, writes, web_writes));
}

// ---- opens -------------------------------------------------------------------

/// A brokered FD that is not a socket is refused before any byte, and the
/// visit is not opened.
#[tokio::test]
async fn an_open_on_a_brokered_fd_that_is_no_socket_is_refused() {
    token_key();
    let dir = tempfile::tempdir().unwrap();
    let fd: OwnedFd = std::fs::File::open(dir.path()).unwrap().into();
    let sid = "s-open-dirfd".to_string();
    let msg = open_message(
        4443,
        None,
        sid.clone(),
        mint_open_token(&sid, 4443),
        "direct",
        false,
        "{}",
    );
    let state = GatewayState::new(McpAudit::from_env(None).attach_blackhole(), None);
    let (ok, error) = open_on(
        &state,
        crate::mcp_fix_e2e_tests::granting_access_guard(),
        fd,
        msg,
    )
    .await;
    assert!(!ok);
    assert_eq!(error.as_deref(), Some("Upstream connection unavailable"));
    assert!(!state.lock_inner().sessions.contains_key(&sid));
}

/// An open asking for `suspend` is refused where nothing can resume the
/// visit (no web channel).
#[tokio::test]
async fn an_open_asking_suspend_without_resume_is_refused() {
    token_key();
    let up = FakeUpstream::start(Mode::default()).await;
    let port = up.addr.port();
    let sid = "s-open-suspend".to_string();
    let mut msg = open_message(
        port,
        Some(up.spki_pin.clone()),
        sid.clone(),
        mint_open_token(&sid, port),
        "direct",
        false,
        "{}",
    );
    if let Message::McpSessionOpen {
        envelope_on_exceed, ..
    } = &mut msg
    {
        *envelope_on_exceed = "suspend".into();
    }
    let state = GatewayState::new(McpAudit::from_env(None).attach_blackhole(), None);
    let fd = OwnedFd::from(up.tcp().await.into_std().unwrap());
    let (ok, error) = open_on(
        &state,
        crate::mcp_fix_e2e_tests::granting_access_guard(),
        fd,
        msg,
    )
    .await;
    assert!(!ok);
    assert!(error.unwrap().contains("requires Resume recours"));
    assert!(!state.lock_inner().sessions.contains_key(&sid));
}

/// An open with an out-of-range body cap and no recording date still
/// opens: the cap stays at 1 MiB, the recording is dated now.
#[tokio::test]
async fn an_open_with_no_body_cap_and_no_recording_date_opens() {
    token_key();
    let up = FakeUpstream::start(Mode::default()).await;
    let port = up.addr.port();
    let sid = "s-open-defaults".to_string();
    let mut msg = open_message(
        port,
        Some(up.spki_pin.clone()),
        sid.clone(),
        mint_open_token(&sid, port),
        "direct",
        false,
        "{}",
    );
    if let Message::McpSessionOpen {
        max_body_bytes,
        recording_open_unix,
        ..
    } = &mut msg
    {
        *max_body_bytes = 0;
        *recording_open_unix = 0;
    }
    let dir = tempfile::tempdir().unwrap();
    let state = GatewayState::new(
        McpAudit::with_recording_dir(dir.path().to_path_buf()).attach_blackhole(),
        None,
    );
    let fd = OwnedFd::from(up.tcp().await.into_std().unwrap());
    let before = unix_now() as u64;
    let (ok, error) = open_on(
        &state,
        crate::mcp_fix_e2e_tests::granting_access_guard(),
        fd,
        msg,
    )
    .await;
    assert!(ok, "{error:?}");
    let rel = crate::mcp_recording::compute_jsonl_relative_path(&sid, before);
    assert!(dir.path().join(rel).exists(), "recording dated at the open");
}

// ---- discovery -----------------------------------------------------------------

fn discover_msg(sid: &str, host: &str, port: u16, pin: Option<String>) -> Message {
    use shared::session_token::{SessionToken, SessionTokenParams};
    let token = SessionToken::mint(
        token_key(),
        unix_now() as u64,
        SessionTokenParams {
            session_id: sid.into(),
            user_uuid: "user-d".into(),
            asset_uuid: "asset-d".into(),
            protocol: "mcp".into(),
            host: "localhost".into(),
            port,
            target_service: shared::messages::Service::ProxyMcp,
        },
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    Message::McpDiscover {
        request_id: 1,
        session_id: sid.into(),
        asset_id: "asset-d".into(),
        user_id: "user-d".into(),
        upstream_host: host.into(),
        upstream_port: port,
        credential_blob: Vec::new(),
        session_token: token,
        upstream_tls_spki_pin: pin,
    }
}

async fn discover_on(
    pending: Option<OwnedFd>,
    msg: Message,
) -> (bool, Option<String>, Option<String>) {
    let Message::McpDiscover { session_id, .. } = &msg else {
        unreachable!()
    };
    let map = match pending {
        Some(fd) => {
            let map: PendingConnections = Arc::default();
            map.lock().await.insert(session_id.clone(), fd.into());
            Some(map)
        }
        None => None,
    };
    let dir = tempfile::tempdir().unwrap();
    match handle_mcp_discover(
        &GatewayState::new(McpAudit::with_recording_dir(dir.path().to_path_buf()), None),
        map,
        None,
        msg,
    )
    .await
    {
        Some(Message::McpDiscovered {
            success,
            tools_json,
            error,
            ..
        }) => (success, tools_json, error),
        other => panic!("expected McpDiscovered, got {other:?}"),
    }
}

/// A discovery fails, naming why, when nothing brokered can reach the
/// server: no FD passing, an FD that is no socket, a URL for a host.
#[tokio::test]
async fn a_discovery_without_a_usable_upstream_names_why() {
    let (ok, _, error) = discover_on(None, discover_msg("d-nofd", "localhost", 443, None)).await;
    assert!(!ok);
    assert_eq!(error.as_deref(), Some("FD passing not configured"));

    let dir = tempfile::tempdir().unwrap();
    let fd: OwnedFd = std::fs::File::open(dir.path()).unwrap().into();
    let (ok, _, error) =
        discover_on(Some(fd), discover_msg("d-dirfd", "localhost", 443, None)).await;
    assert!(!ok);
    assert!(error.unwrap().starts_with("FD to TcpStream"));

    let (ok, _, error) = discover_on(
        Some(some_fd()),
        discover_msg("d-url", "https://localhost", 443, None),
    )
    .await;
    assert!(!ok);
    assert_eq!(
        error.as_deref(),
        Some("upstream_host must be a bare hostname (no URL scheme)")
    );
}

/// A server whose `tools/list` fails, or answers a JSON-RPC error, gives
/// the admin the reason, not an empty catalogue.
#[tokio::test]
async fn a_discovery_whose_list_fails_names_the_server_error() {
    for (reply, expect) in [
        (
            json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32000, "message": "list refused"}}),
            "MCP upstream error: list refused",
        ),
        (
            json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32000}}),
            "MCP upstream error: upstream_error",
        ),
        (
            json!({"jsonrpc": "2.0", "id": 999, "result": {"tools": []}}),
            "tools/list: ",
        ),
    ] {
        let mut mode = Mode::default();
        mode.raw_replies.insert("tools/list".into(), reply);
        let up = FakeUpstream::start(mode).await;
        let port = up.addr.port();
        let fd = OwnedFd::from(up.tcp().await.into_std().unwrap());
        let (ok, tools, error) = discover_on(
            Some(fd),
            discover_msg("d-list", "localhost", port, Some(up.spki_pin.clone())),
        )
        .await;
        assert!(!ok);
        assert!(tools.is_none());
        let error = error.unwrap();
        assert!(error.starts_with(expect), "{error}");
    }
}

/// An approved plan is sealed at access, and its step then runs on
/// access's word.
#[tokio::test]
async fn an_approved_plan_sealed_at_access_runs_its_step() {
    let mut e = hitl_session(true).await;
    let sealed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&sealed);
    e.state.access_guard = Some(scripted_access_guard(move |req| match req {
        AccessRequest::SealMcpMandate { contract_json, .. } => {
            seen.lock().unwrap().push(contract_json.clone());
            AccessResponse::McpMandateSealed {
                sealed_digest: "d-access".into(),
                expires_at: unix_now() + 900.0,
            }
        }
        AccessRequest::CheckStepAuthorized { .. } => AccessResponse::McpCheckStepAllowed {
            step_id: "1".into(),
            call_digest: mandate::digest_call_body("echo", Some(&json!({"msg": "seal-ok"}))),
        },
        _ => AccessResponse::McpMandateAck,
    }));
    let pid = first_hitl_call(
        &mut e,
        json!({"msg": "seal-ok", "vauban": crate::mcp_fix_e2e_tests::echo_mission("Seal the echo at access.")}),
    )
    .await;
    decide(&e, &pid, "approve", "admin-e2e").await;
    let contracts = sealed.lock().unwrap().clone();
    assert_eq!(contracts.len(), 1);
    assert!(contracts[0].contains("seal-ok"), "{contracts:?}");
    let (_, out) = e.call("echo", json!({"msg": "seal-ok"})).await;
    assert!(out.get("result").is_some(), "{out}");
    assert_eq!(e.up.tool_calls(), 1);
}

/// Battle: an `initialize` waiting for the connection behind a slow
/// call is cut when the visit ends meanwhile: it never reaches the
/// server, the agent reads that its visit ended.
#[tokio::test]
async fn battle_an_initialize_waiting_behind_a_call_is_cut_when_the_visit_ends() {
    let e = E2e::start(Mode {
        call_delay: Some(Duration::from_millis(400)),
        ..Mode::default()
    })
    .await;
    let call = tokio::spawn(crate::mcp_fix_e2e_tests::post(
        e.state.clone(),
        e.token.clone(),
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "echo", "arguments": {"msg": "slow"}}}),
    ));
    wait_until("the call is on the wire", || e.up.tool_calls() == 1).await;
    let init = tokio::spawn(crate::mcp_fix_e2e_tests::post(
        e.state.clone(),
        e.token.clone(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "initialize",
               "params": {"protocolVersion": "2025-03-26"}}),
    ));
    wait_until("the initialize is recorded, waiting its turn", || {
        e.jsonl().iter().any(|v| v["event"] == "initialize")
    })
    .await;
    e.state.terminate_session(&e.sid, "admin_terminate");
    let (_, out) = init.await.unwrap();
    assert_eq!(out["error"]["code"], rpc_codes::SESSION_TERMINATED, "{out}");
    let _ = call.await.unwrap();
    assert!(
        !e.up
            .received()
            .iter()
            .any(|r| r.body["method"] == "initialize"),
        "the cut initialize never reached the server"
    );
}
