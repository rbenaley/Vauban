//! Mission Seal laws over generated contracts (MCP Arch §13.3).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use proptest::prelude::*;
use serde_json::{Map, Value, json};
use shared::mcp_mandate::{
    ApprovalKind, BindingMode, CheckStepOutcome, Contract, ContractStep, MandateState, StepOutcome,
    all_steps_done, check_step, digest_call_body, parse_contract, parse_story, seal_mandate,
    settle_inflight, settle_step, strip_vauban_from_rpc_body,
};
use shared::mcp_tool_fingerprint::schema_fingerprint;

/// The upstream answered the step in flight (as the proxy settles it).
fn commit_step_result(m: &mut MandateState, step_id: &str, call_digest: &str, body: Value) {
    if m.inflight
        .as_ref()
        .is_some_and(|(s, d)| s == step_id && d == call_digest)
    {
        settle_step(m, call_digest, StepOutcome::Committed(body));
    }
}

/// The call of the step in flight never left Vauban.
fn rollback_inflight(m: &mut MandateState) {
    settle_inflight(m, StepOutcome::NotSent);
}

const OPS: [&str; 3] = ["echo", "get_time", "read_file"];

/// Steps `s0..sN`, unique arguments per step, edges only from lower to
/// higher index so index order is always a valid execution order.
fn contract() -> impl Strategy<Value = Contract> {
    (1usize..6)
        .prop_flat_map(|n| {
            (
                prop::collection::vec(0usize..OPS.len(), n),
                prop::collection::vec((0..n, 0..n), 0..n * 2),
            )
        })
        .prop_map(|(ops, raw_edges)| {
            let steps = ops
                .iter()
                .enumerate()
                .map(|(i, op)| ContractStep {
                    step_id: format!("s{i}"),
                    operation: OPS[*op].to_string(),
                    intent: format!("Generated step number {i}"),
                    mode: BindingMode::Literal,
                    arguments: json!({ "i": i }),
                    precedes: vec![],
                })
                .collect();
            let edges = raw_edges
                .into_iter()
                .filter(|(a, b)| a < b)
                .map(|(a, b)| [format!("s{a}"), format!("s{b}")])
                .collect();
            Contract {
                approval: ApprovalKind::Mission,
                steps,
                edges,
            }
        })
}

fn seal(c: &Contract) -> MandateState {
    seal_mandate("m1", "sess1", "asset1", c, 1_000.0).expect("seal")
}

fn snapshot(m: &MandateState) -> Value {
    serde_json::to_value(m).expect("mandate serializes")
}

fn call(m: &mut MandateState, step: &ContractStep) -> CheckStepOutcome {
    check_step(m, &step.operation, Some(&step.arguments))
}

/// Run every step in index order, committing a body per step.
fn run_all(m: &mut MandateState, c: &Contract) -> Result<(), TestCaseError> {
    for s in &c.steps {
        match call(m, s) {
            CheckStepOutcome::Allow {
                step_id,
                call_digest,
            } => {
                prop_assert_eq!(&step_id, &s.step_id);
                commit_step_result(m, &step_id, &call_digest, json!({ "ok": step_id }));
            }
            other => prop_assert!(false, "{} refused: {other:?}", s.step_id),
        }
    }
    Ok(())
}

fn chars(n: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(vec!['a', 'é', '漢', '🙂']), n)
        .prop_map(|v| v.into_iter().collect())
}

proptest! {
    #[test]
    fn sealed_contract_runs_in_order_then_replays(c in contract()) {
        prop_assert!(parse_contract(&serde_json::to_value(&c).unwrap()).is_ok());
        let mut m = seal(&c);
        run_all(&mut m, &c)?;
        prop_assert!(all_steps_done(&m));
        for s in &c.steps {
            match call(&mut m, s) {
                CheckStepOutcome::Replay { step_id, cached } => {
                    prop_assert_eq!(&cached, &json!({ "ok": step_id }));
                }
                other => prop_assert!(false, "replay of {} gave {other:?}", s.step_id),
            }
        }
    }

    /// Any number an agent writes gives one digest, however many services
    /// read it and write it again.
    #[test]
    fn prop_a_number_keeps_its_digest_on_its_way(bits in any::<u64>()) {
        let number = f64::from_bits(bits);
        prop_assume!(number.is_finite());
        let read: Value = serde_json::from_str(&format!("{{\"x\":{number:e}}}")).unwrap();
        let passed_on: Value = serde_json::from_str(&read.to_string()).unwrap();
        prop_assert_eq!(read["x"].as_f64(), Some(number));
        prop_assert_eq!(
            digest_call_body("set", Some(&passed_on)),
            digest_call_body("set", Some(&read))
        );
    }

    /// Whatever a plan repeats and in whatever order the agent calls: a
    /// call runs as many times as it was approved, never more.
    #[test]
    fn a_repeated_call_runs_as_often_as_it_was_approved(
        ops in prop::collection::vec(0usize..3, 1..8),
        calls in prop::collection::vec(0usize..3, 0..40),
    ) {
        let steps: Vec<Value> = ops
            .iter()
            .enumerate()
            .map(|(i, op)| json!({"step_id": i.to_string(), "operation": format!("op{op}"),
                                  "intent": "a repeated step", "mode": "literal"}))
            .collect();
        let raw = json!({"approval": "mission", "steps": steps});
        let mut m = seal(&parse_contract(&raw).unwrap());
        let mut ran = [0usize; 3];
        for op in calls {
            let planned = ops.iter().filter(|o| **o == op).count();
            match check_step(&mut m, &format!("op{op}"), None) {
                CheckStepOutcome::Allow { step_id, call_digest } => {
                    ran[op] += 1;
                    commit_step_result(&mut m, &step_id, &call_digest, json!(ran[op]));
                }
                CheckStepOutcome::Replay { cached, .. } => {
                    prop_assert_eq!(ran[op], planned);
                    prop_assert_eq!(cached, json!(planned));
                }
                CheckStepOutcome::Deny { .. } => prop_assert_eq!(planned, 0),
            }
            prop_assert!(ran[op] <= planned);
        }
    }

    #[test]
    fn off_contract_tool_is_denied_without_state_change(c in contract(), tool in "[a-z_]{1,12}") {
        prop_assume!(!OPS.contains(&tool.as_str()));
        let mut m = seal(&c);
        let before = snapshot(&m);
        prop_assert_eq!(
            check_step(&mut m, &tool, Some(&json!({}))),
            CheckStepOutcome::Deny { reason: "step_not_in_contract" }
        );
        prop_assert_eq!(snapshot(&m), before);
    }

    #[test]
    fn wrong_arguments_are_denied_without_state_change(c in contract(), pick in any::<prop::sample::Index>(), bad in any::<i64>()) {
        let s = pick.get(&c.steps);
        prop_assume!(bad >= c.steps.len() as i64 || bad < 0);
        let mut m = seal(&c);
        let before = snapshot(&m);
        prop_assert_eq!(
            check_step(&mut m, &s.operation, Some(&json!({ "i": bad }))),
            CheckStepOutcome::Deny { reason: "args_mismatch_or_precedence" }
        );
        prop_assert_eq!(snapshot(&m), before);
    }

    #[test]
    fn a_step_never_runs_before_its_predecessor(c in contract()) {
        prop_assume!(!c.edges.is_empty());
        let [_, to] = &c.edges[0];
        let s = c.steps.iter().find(|s| &s.step_id == to).unwrap();
        let mut m = seal(&c);
        let before = snapshot(&m);
        prop_assert_eq!(
            call(&mut m, s),
            CheckStepOutcome::Deny { reason: "args_mismatch_or_precedence" }
        );
        prop_assert_eq!(snapshot(&m), before);
    }

    #[test]
    fn reloaded_mandate_behaves_like_the_live_one(c in contract(), done in 0usize..6) {
        let mut live = seal(&c);
        let done = done.min(c.steps.len());
        for s in &c.steps[..done] {
            if let CheckStepOutcome::Allow { step_id, call_digest } = call(&mut live, s) {
                commit_step_result(&mut live, &step_id, &call_digest, json!(step_id));
            }
        }
        let mut reloaded: MandateState =
            serde_json::from_str(&serde_json::to_string(&live).unwrap()).unwrap();
        prop_assert_eq!(snapshot(&reloaded), snapshot(&live));
        for s in &c.steps {
            prop_assert_eq!(call(&mut reloaded, s), call(&mut live, s));
        }
    }

    #[test]
    fn rollback_restores_the_step(c in contract()) {
        let mut m = seal(&c);
        let first = &c.steps[0];
        let a = call(&mut m, first);
        let allowed = matches!(a, CheckStepOutcome::Allow { .. });
        prop_assert!(allowed);
        prop_assert_eq!(call(&mut m, first), CheckStepOutcome::Deny { reason: "step_inflight" });
        rollback_inflight(&mut m);
        prop_assert_eq!(call(&mut m, first), a);
    }

    #[test]
    fn seal_digest_binds_every_argument(c in contract(), pick in any::<prop::sample::Index>()) {
        let d = seal(&c).sealed_digest;
        prop_assert_eq!(&seal(&c).sealed_digest, &d);
        let mut changed = c.clone();
        let i = pick.index(changed.steps.len());
        changed.steps[i].arguments = json!({ "i": i, "extra": true });
        prop_assert_ne!(seal(&changed).sealed_digest, d);
    }

    #[test]
    fn story_bounds_count_characters(summary in (0usize..260).prop_flat_map(chars)) {
        let n = summary.chars().count();
        let ok = "x".repeat(20);
        let story = json!({ "summary": summary, "context": ok, "objective": ok, "risks": ok });
        prop_assert_eq!(parse_story(&story).is_ok(), (10..=200).contains(&n), "summary of {} chars", n);
    }

    #[test]
    fn contract_intent_bounds_count_characters(intent in (0usize..560).prop_flat_map(chars)) {
        let n = intent.chars().count();
        let raw = json!({
            "approval": "mission",
            "steps": [{ "step_id": "1", "operation": "echo", "intent": intent, "mode": "literal", "arguments": {} }]
        });
        prop_assert_eq!(parse_contract(&raw).is_ok(), (10..=500).contains(&n), "intent of {} chars", n);
    }

    #[test]
    fn fingerprint_ignores_key_order_and_binds_content(
        props in prop::collection::btree_map("[a-z]{1,6}", any::<i32>(), 1..6),
        desc in "\\PC{0,20}",
    ) {
        let forward: Map<String, Value> = props.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        let backward: Map<String, Value> = props.iter().rev().map(|(k, v)| (k.clone(), json!(v))).collect();
        let a = schema_fingerprint("tool", &desc, Some(&Value::Object(forward.clone())));
        prop_assert_eq!(&a, &schema_fingerprint("tool", &desc, Some(&Value::Object(backward))));
        prop_assert_ne!(&a, &schema_fingerprint("tool", &format!("{desc}!"), Some(&Value::Object(forward.clone()))));
        let mut mutated = forward;
        let k = mutated.keys().next().unwrap().clone();
        mutated.insert(k, json!("changed"));
        prop_assert_ne!(&a, &schema_fingerprint("tool", &desc, Some(&Value::Object(mutated))));
    }

    #[test]
    fn strip_removes_every_vauban_key_and_keeps_the_rest(
        args in prop::collection::btree_map("[a-z]{1,6}", any::<i32>(), 0..4),
        meta in prop::collection::btree_map("[a-z]{1,6}", any::<i32>(), 0..3),
    ) {
        prop_assume!(!args.contains_key("vauban") && !meta.contains_key("vauban"));
        let mut a: Map<String, Value> = args.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        a.insert("vauban".into(), json!({ "story": {}, "contract": {} }));
        let mut m: Map<String, Value> = meta.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        m.insert("vauban".into(), json!({ "pending_id": "p1" }));
        let mut body = json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "echo", "arguments": a, "_meta": m } });
        strip_vauban_from_rpc_body(&mut body);
        prop_assert!(body.pointer("/params/arguments/vauban").is_none());
        prop_assert!(body.pointer("/params/_meta/vauban").is_none());
        for (k, v) in &args {
            prop_assert_eq!(body.pointer(&format!("/params/arguments/{k}")), Some(&json!(v)));
        }
        if meta.is_empty() {
            prop_assert!(body.pointer("/params/_meta").is_none());
        }
        for (k, v) in &meta {
            prop_assert_eq!(body.pointer(&format!("/params/_meta/{k}")), Some(&json!(v)));
        }
    }
}

/// One move of a racing agent: ask for a step, or settle the call in flight.
#[derive(Debug, Clone)]
enum Move {
    Check(prop::sample::Index),
    Settle(u8),
}

fn moves() -> impl Strategy<Value = Vec<Move>> {
    prop::collection::vec(
        prop_oneof![
            3 => any::<prop::sample::Index>().prop_map(Move::Check),
            2 => (0u8..4).prop_map(Move::Settle),
        ],
        0..48,
    )
}

proptest! {
    /// Calls arrive in any order and every call ends in any way. A step
    /// never runs twice, never starts before every predecessor succeeded,
    /// and nothing starts once a call ended with an unknown result.
    #[test]
    fn a_sealed_step_runs_once_and_in_order(c in contract(), ms in moves()) {
        use shared::mcp_mandate::{StepOutcome, settle_step};
        use std::collections::{HashMap, HashSet};
        let mut m = seal(&c);
        let preds: HashMap<String, Vec<String>> = m
            .steps
            .iter()
            .map(|s| (s.step_id.clone(), s.predecessors.clone()))
            .collect();
        let mut in_flight: Option<(String, String)> = None;
        let mut sent: HashMap<String, u32> = HashMap::new();
        let mut succeeded: HashSet<String> = HashSet::new();
        let mut unknown_seen = false;
        for mv in ms {
            match mv {
                Move::Check(i) => {
                    let s = i.get(&c.steps);
                    if let CheckStepOutcome::Allow { step_id, call_digest } = call(&mut m, s) {
                        prop_assert!(in_flight.is_none(), "two steps in flight");
                        prop_assert!(!unknown_seen, "{step_id} allowed after an unknown outcome");
                        for p in &preds[&step_id] {
                            prop_assert!(succeeded.contains(p), "{step_id} before {p} succeeded");
                        }
                        in_flight = Some((step_id, call_digest));
                    }
                }
                Move::Settle(k) => {
                    let Some((step_id, digest)) = in_flight.take() else { continue };
                    let outcome = match k {
                        0 => StepOutcome::Committed(json!({ "ok": step_id })),
                        1 => StepOutcome::NotSent,
                        2 => StepOutcome::Failed(json!({ "error": step_id })),
                        _ => StepOutcome::Unknown,
                    };
                    match outcome {
                        StepOutcome::Committed(_) => {
                            *sent.entry(step_id.clone()).or_default() += 1;
                            succeeded.insert(step_id.clone());
                        }
                        StepOutcome::Failed(_) => {
                            *sent.entry(step_id.clone()).or_default() += 1;
                        }
                        StepOutcome::Unknown => {
                            *sent.entry(step_id.clone()).or_default() += 1;
                            unknown_seen = true;
                        }
                        StepOutcome::NotSent => {}
                    }
                    settle_step(&mut m, &digest, outcome);
                }
            }
            for (step, n) in &sent {
                prop_assert!(*n <= 1, "{step} reached the upstream {n} times");
            }
        }
    }
}

proptest! {
    /// Whatever settles arrive, of whatever mission and run, only the one
    /// that names the step in flight moves the mission.
    #[test]
    fn prop_only_the_named_run_settles(
        c in contract(),
        settles in proptest::collection::vec((any::<bool>(), 0u8..4, 0usize..3), 1..12),
    ) {
        let mut m = seal(&c);
        let id = m.mandate_id.clone();
        let mut call = None;
        for s in &c.steps {
            let out = shared::mcp_mandate::check_run(&mut m, &id, "2", &s.operation, Some(&s.arguments));
            if let CheckStepOutcome::Allow { call_digest, .. } = out {
                call = Some(call_digest);
                break;
            }
        }
        let Some(digest) = call else { return Ok(()) };
        for (same, run, kind) in settles {
            let before = snapshot(&m);
            let live = m.inflight.is_some() && same && run == 2;
            let outcome = [StepOutcome::NotSent, StepOutcome::Unknown, StepOutcome::Committed(json!(1))][kind].clone();
            let mission = if same { id.as_str() } else { "another" };
            shared::mcp_mandate::settle_run(&mut m, mission, &run.to_string(), &digest, outcome);
            prop_assert_eq!(snapshot(&m) != before, live);
        }
    }
}
