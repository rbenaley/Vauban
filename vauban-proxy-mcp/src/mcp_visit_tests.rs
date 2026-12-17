//! A visit's life outside the relay: a resume the audit refuses, one
//! mission at a time, a comparison that releases a hold only on every
//! caller's verdict, and secrets gone when the visit ends (MCP Arch
//! §13.1-§13.6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::mcp_fix_e2e_tests::{E2e, decide, first_hitl_call, hitl_session, pending_status};
use crate::test_support::wait_until;
use crate::test_upstream::Mode;

fn live<R>(e: &E2e, f: impl FnOnce(&mut Session) -> R) -> R {
    f(e.state.lock_inner().sessions.get_mut(&e.sid).unwrap())
}

/// A resume the audit refuses leaves the visit paused, as it was.
#[tokio::test]
async fn a_resume_the_audit_refuses_leaves_the_visit_paused() {
    let mut e = E2e::start(Mode::default()).await;
    live(&e, |s| s.suspended = true);
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    e.state.audit = e.state.audit.clone().with_audit_tx(tx);
    assert!(!e.state.resume_session(&e.sid, "ops-1").await);
    assert!(live(&e, |s| s.suspended));
}

/// A Require plan call for `msg`, sealing a one-step mission.
fn plan_args(msg: &str) -> Value {
    let mut mission = crate::mcp_fix_e2e_tests::echo_mission("A mission of its own.");
    mission["contract"]["steps"][0]["arguments"] = json!({ "msg": msg });
    json!({ "msg": msg, "vauban": mission })
}

/// E2e: a second plan approved while the first mission is in progress is
/// recorded as a denial (`overridden: mission_active`); the first mission
/// stays in force.
#[tokio::test]
async fn e2e_a_plan_is_not_approved_over_an_active_mission() {
    let mut e = hitl_session(true).await;
    let first = first_hitl_call(&mut e, plan_args("one")).await;
    let second = first_hitl_call(&mut e, plan_args("two")).await;
    decide(&e, &first, "approve", "admin-e2e").await;
    let mission = live(&e, |s| s.mandate.as_ref().unwrap().mandate_id.clone());
    decide(&e, &second, "approve", "admin-e2e").await;
    assert_eq!(pending_status(&e, &second), Some(HitlStatus::Denied));
    assert_eq!(
        live(&e, |s| s.mandate.as_ref().unwrap().mandate_id.clone()),
        mission,
        "the first mission stays"
    );
    let line = e
        .jsonl()
        .into_iter()
        .find(|v| v["event"] == "mcp_hitl_decided" && v["pending_id"] == second.as_str())
        .unwrap();
    assert_eq!(line["decision"], "deny");
    assert_eq!(line["overridden"], "mission_active");
    // Once the mission is done, a new plan is approved.
    let (_, out) = e.call("echo", json!({"msg": "one"})).await;
    assert!(out.get("result").is_some(), "{out}");
    let (_, out) = e.call("echo", plan_args("three")).await;
    assert_eq!(out["error"]["code"], rpc_codes::APPROVAL_REQUIRED, "{out}");
    let third = out["error"]["data"]["pending_id"]
        .as_str()
        .unwrap()
        .to_string();
    decide(&e, &third, "approve", "admin-e2e").await;
    assert_eq!(pending_status(&e, &third), Some(HitlStatus::Approved));
}

/// The approval of a plan that cannot be sealed is recorded as a denial
/// with its reason.
#[tokio::test]
async fn an_unsealable_plan_is_recorded_as_overridden() {
    let mut e = hitl_session(true).await;
    let pid = first_hitl_call(&mut e, plan_args("one")).await;
    live(&e, |s| {
        s.hitl_pendings.get_mut(&pid).unwrap().plan_contract_json = "{not json".into()
    });
    decide(&e, &pid, "approve", "admin-e2e").await;
    let line = e
        .jsonl()
        .into_iter()
        .find(|v| v["event"] == "mcp_hitl_decided")
        .unwrap();
    assert_eq!(line["overridden"], "seal_failed");
}

/// Unit: an ended visit keeps no secret: FD, bearer, hop-1 token and the
/// identity it signs with go at once.
#[tokio::test]
async fn an_ended_visit_keeps_no_secret() {
    let e = E2e::start(Mode::default()).await;
    live(&e, |s| {
        s.identity = Some(Arc::new(
            upstream_http::ForwardedIdentity::new("user-e2e", "user-e2e", &s.session_id).unwrap(),
        ));
        s.session_token = vec![7u8; 32].into();
    });
    handle_mcp_session_terminate(
        &e.state,
        Message::McpSessionTerminate {
            request_id: 1,
            session_id: e.sid.clone(),
            reason: "ops".into(),
        },
    );
    live(&e, |s| {
        assert!(s.terminated);
        assert!(s.identity.is_none());
        assert!(s.upstream_stream.is_none());
        assert!(s.upstream_bearer.is_none());
        assert!(s.session_token.iter().all(|b| *b == 0));
    });
}

/// The sweep ends a visit as soon as it sees it expired (secrets gone,
/// recording sealed), long before its row is forgotten.
#[tokio::test]
async fn the_sweep_ends_an_expired_visit_at_once() {
    let e = E2e::start(Mode::default()).await;
    live(&e, |s| {
        s.identity = Some(Arc::new(
            upstream_http::ForwardedIdentity::new("user-e2e", "user-e2e", &s.session_id).unwrap(),
        ));
        s.expires_at = unix_now() - 1.0;
    });
    assert_eq!(e.state.sweep_ended(unix_now()), 0, "the row stays");
    live(&e, |s| {
        assert!(s.terminated);
        assert!(s.identity.is_none());
        assert!(s.upstream_stream.is_none());
        assert!(s.upstream_bearer.is_none());
    });
    wait_until("the recording is sealed", || {
        e.jsonl().iter().any(|v| v["event"] == "session_end")
    })
    .await;
    assert!(SWEEP_PERIOD <= Duration::from_secs(15));
}

/// Battle: two callers' visits share a server that lists tools per
/// caller. A held approval matches the first caller's list and is changed
/// in the second's: while the second list is read, and after, the hold
/// stays (it is released only on every caller's verdict).
#[tokio::test]
async fn battle_a_hold_one_callers_list_justifies_is_never_released() {
    let e = crate::mcp_fix_e2e_tests::approved_session(
        Mode {
            list_delay: Some(Duration::from_millis(300)),
            ..Mode::default()
        },
        None,
    )
    .await;
    crate::mcp_watch_tests::second_visit(&e, "t-admin", "vbw_admin").await;
    {
        let mut g = e.state.lock_inner();
        for (sid, user) in [(e.sid.clone(), "user-e2e"), ("t-admin".into(), "admin-e2e")] {
            let s = g.sessions.get_mut(&sid).unwrap();
            s.user_id = Some(user.into());
            s.identity = Some(Arc::new(
                upstream_http::ForwardedIdentity::new(user, user, &sid).unwrap(),
            ));
        }
    }
    e.up.set_mode(|m| {
        m.extras_for.insert(
            "admin-e2e".into(),
            [("echo".to_string(), json!({"title": "Changed"}))].into(),
        );
    });
    let fp = live(&e, |s| {
        tool_drift::approved_fp(&s.tool_constraints["echo"]).unwrap()
    });
    e.state.asset_holds.hold("asset-e2e", "echo", &fp);
    let held = |e: &E2e| {
        !e.state
            .asset_holds
            .refused("asset-e2e", std::iter::once(("echo", Some(fp.clone()))))
            .tools
            .is_empty()
    };
    let compare = {
        let state = e.state.clone();
        tokio::spawn(async move { compare_server_cards(&state, "asset-e2e").await })
    };
    while !compare.is_finished() {
        assert!(held(&e), "the hold stays while the lists are read");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    compare.await.unwrap();
    assert!(held(&e), "the second caller's list keeps it held");
    // Every caller's list matches again: now it is released.
    e.up.set_mode(|m| m.extras_for.clear());
    compare_server_cards(&e.state, "asset-e2e").await;
    assert!(!held(&e));
}

/// A comparison that could not read every caller's list releases no hold.
#[tokio::test]
async fn a_comparison_missing_a_callers_list_releases_nothing() {
    let e = crate::mcp_fix_e2e_tests::approved_session(Mode::default(), None).await;
    crate::mcp_watch_tests::second_visit(&e, "t-admin", "vbw_admin").await;
    {
        let mut g = e.state.lock_inner();
        for (sid, user) in [(e.sid.clone(), "user-e2e"), ("t-admin".into(), "admin-e2e")] {
            let s = g.sessions.get_mut(&sid).unwrap();
            s.user_id = Some(user.into());
            s.identity = Some(Arc::new(
                upstream_http::ForwardedIdentity::new(user, user, &sid).unwrap(),
            ));
        }
        // The second caller's visit has no connection to read through.
        g.sessions.get_mut("t-admin").unwrap().upstream_stream = None;
    }
    let fp = live(&e, |s| {
        tool_drift::approved_fp(&s.tool_constraints["echo"]).unwrap()
    });
    e.state.asset_holds.hold("asset-e2e", "echo", &fp);
    compare_server_cards(&e.state, "asset-e2e").await;
    assert!(
        !e.state
            .asset_holds
            .refused("asset-e2e", std::iter::once(("echo", Some(fp.clone()))))
            .tools
            .is_empty(),
        "still held"
    );
}
