//! The end of a visit that keeps asking for what its grant refuses (M5).
//!
//! An agent probing tools, arguments, keys or a plan to find what passes
//! is refused each time, and each refusal is recorded. More than
//! [`REFUSAL_FLOOD_MAX`] policy refusals within
//! [`REFUSAL_FLOOD_WINDOW_SECS`] end the visit (`refusal_flood`): the
//! request past the limit gets its own refusal, every later one reads
//! [`REFUSAL_FLOOD_SENTENCE`].
//!
//! Only policy refusals count ([`POLICY_REASONS`]). A refusal Vauban, the
//! server or the visit's state causes ([`NOT_POLICY_REASONS`]) never does:
//! an agent is right to retry it. The lists are closed: every reason the
//! proxy records is in one of them (invariant test); a reason in neither
//! counts, and is logged as an error. The count is of refusals, not of
//! WORM lines; every reason H7 coalesces (`audit::RETRYABLE_DENY_REASONS`)
//! is one that never counts.
//!
//! A perimeter drift (a call outside the sealed mission,
//! `mcp_mandate::is_perimeter_drift`) is a policy refusal with its own,
//! stronger sanction: web suspends the group, revokes the key or deletes
//! the account. It never counts towards the flood, so the flood can
//! never end the visit before web applies that sanction ([`Class::PerimeterDrift`]).

use std::collections::VecDeque;

/// `data.reason` of the closed visit, web's stored reason and the
/// `session_end` reason (wire, frozen).
pub const REFUSAL_FLOOD: &str = "refusal_flood";

/// What the agent reads once its visit ended on a refusal flood (wire,
/// frozen).
pub const REFUSAL_FLOOD_SENTENCE: &str =
    "Session closed because too many of its calls were refused. Open a new session to continue.";

/// More policy refusals than this within the window end the visit.
pub const REFUSAL_FLOOD_MAX: usize = 100;
/// The window of [`REFUSAL_FLOOD_MAX`], in seconds.
pub const REFUSAL_FLOOD_WINDOW_SECS: f64 = 60.0;

/// Every closing sentence starts so: the refusal of a visit already
/// ended is its closing sentence, never a policy refusal.
pub(crate) const CLOSING_SENTENCE_PREFIX: &str = "Session closed because ";

/// Decisions whose reason says whether the refusal is the policy's.
const REFUSED_DECISIONS: [&str; 2] = ["deny", "hitl_deny"];

/// Decisions that are never a policy refusal: a throttled call (the
/// envelope acts on it), a paused visit (a supervisor may resume it), a
/// call waiting for approval, a done step answered from the cache, a
/// server that answered wrongly.
pub(crate) const NOT_POLICY_DECISIONS: [&str; 5] = [
    "throttle",
    "suspended",
    "hitl_pending",
    "mandate_replay",
    "upstream_error",
];

/// Policy refusals: the agent asked for what its grant does not allow.
/// A tool not granted or not approved, arguments outside the schema or a
/// forbidden key, a key or an `id` Vauban refuses, a HITL refusal, a call
/// outside the mission or the plan. A reason with
/// detail (`invalid_contract: ...`) is listed by its code.
pub(crate) const POLICY_REASONS: [&str; 16] = [
    "tool_not_allowed",
    "tool_pending_or_drift",
    "invalid_params",
    "unknown_key",
    "invalid_id",
    "missing_id",
    "param_too_large",
    "hitl_args_mismatch",
    "hitl_denied_or_exhausted",
    "args_mismatch_or_precedence",
    "step_not_in_contract",
    "mode_not_supported",
    "require_plan_missing_contract",
    "require_plan_story_for_human",
    "invalid_contract",
    "call_not_in_contract_or_args_mismatch",
];

/// Refusals Vauban, the server or the visit's state causes, which an
/// agent is right to retry or which say nothing of what the grant allows:
/// access unreachable, a step in flight, a server that cannot be
/// verified or changed a tool (the tool is quarantined), a paused or ended visit, a throttle, a call whose rules
/// changed while it waited, a schema Vauban cannot check, a mission past
/// its time or interrupted by a step whose outcome is unknown, a request on the wrong door or before `initialize`, a method
/// Vauban does not relay, a client that ends its visit by itself, a vault
/// that did not answer or erred (`vault_unavailable`, `vault_error`: they
/// refuse an open, before any visit counts, and are listed so no later
/// use can count them; a seal the vault refuses, a forgery by the web
/// tier, is no agent's refusal and is in neither list), a request past
/// its visit's share of the relay (`relay_busy`, to retry once one in
/// flight is answered).
pub(crate) const NOT_POLICY_REASONS: [&str; 24] = [
    "mission_in_progress",
    "pdp_unavailable",
    "step_inflight",
    "server_unverifiable",
    "tool_definition_drift",
    "session_suspended",
    "session_unknown",
    "session_terminated",
    "rate_limited",
    "refused_while_waiting",
    "unsupported_schema",
    "mission_expired",
    "mission_interrupted",
    "tunnel_required",
    "initialize_required",
    "method_not_found",
    "unsupported_protocol_version",
    "missing_client_info",
    "upstream_protocol_error",
    "upstream_asked_client",
    "tool_approval_required",
    "vault_unavailable",
    "vault_error",
    "relay_busy",
];

/// Where one recorded refusal stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Policy,
    NotPolicy,
    /// A policy refusal ended by the drift sanction, never counted.
    PerimeterDrift,
    /// In neither list: counted, and logged.
    Unlisted,
}

/// The code of a reason: the part before `:` (`invalid_contract: empty
/// steps` is `invalid_contract`).
fn code(reason: &str) -> &str {
    reason.split(':').next().unwrap_or(reason).trim()
}

/// Where the refusal `decision` / `reason` stands.
pub(crate) fn classify(decision: &str, reason: &str) -> Class {
    if NOT_POLICY_DECISIONS.contains(&decision) || reason.starts_with(CLOSING_SENTENCE_PREFIX) {
        return Class::NotPolicy;
    }
    if !REFUSED_DECISIONS.contains(&decision) {
        return Class::Unlisted;
    }
    let code = code(reason);
    if shared::mcp_mandate::is_perimeter_drift(code) {
        Class::PerimeterDrift
    } else if POLICY_REASONS.contains(&code) {
        Class::Policy
    } else if NOT_POLICY_REASONS.contains(&code) {
        Class::NotPolicy
    } else {
        Class::Unlisted
    }
}

/// Note one policy refusal at `now` in the visit's window. True when the
/// visit is now past the limit.
pub(crate) fn note(times: &mut VecDeque<f64>, now: f64) -> bool {
    while times
        .front()
        .is_some_and(|front| now - front >= REFUSAL_FLOOD_WINDOW_SECS)
    {
        times.pop_front();
    }
    times.push_back(now);
    times.len() > REFUSAL_FLOOD_MAX
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use proptest::prelude::*;

    /// Unit: policy refusals count, Vauban's, the server's and the
    /// visit's state's do not; a reason in neither list is unlisted.
    #[test]
    fn only_policy_refusals_count_towards_the_flood() {
        for (decision, reason, class) in [
            ("deny", "tool_not_allowed", Class::Policy),
            ("deny", "tool_pending_or_drift", Class::Policy),
            ("deny", "tool_definition_drift", Class::NotPolicy),
            ("deny", "invalid_params", Class::Policy),
            ("deny", "unknown_key", Class::Policy),
            ("deny", "invalid_id", Class::Policy),
            ("deny", "missing_id", Class::Policy),
            ("deny", "param_too_large", Class::Policy),
            ("hitl_deny", "hitl_denied_or_exhausted", Class::Policy),
            ("deny", "invalid_contract: empty steps", Class::Policy),
            (
                "deny",
                "require_plan_story_for_human: summary must be 10..200 (trimmed)",
                Class::Policy,
            ),
            ("deny", "step_not_in_contract", Class::PerimeterDrift),
            ("deny", "args_mismatch_or_precedence", Class::PerimeterDrift),
            ("hitl_deny", "mode_not_supported", Class::PerimeterDrift),
            (
                "deny",
                "call_not_in_contract_or_args_mismatch",
                Class::Policy,
            ),
            ("deny", "mission_interrupted", Class::NotPolicy),
            ("deny", "mission_expired", Class::NotPolicy),
            ("deny", "pdp_unavailable", Class::NotPolicy),
            ("deny", "step_inflight", Class::NotPolicy),
            ("deny", "server_unverifiable", Class::NotPolicy),
            ("deny", "refused_while_waiting", Class::NotPolicy),
            ("deny", "unsupported_schema", Class::NotPolicy),
            ("deny", "session_terminated", Class::NotPolicy),
            ("deny", "vault_unavailable", Class::NotPolicy),
            ("deny", "vault_error", Class::NotPolicy),
            ("deny", "relay_busy", Class::NotPolicy),
            ("throttle", "relay_busy", Class::NotPolicy),
            ("deny", REFUSAL_FLOOD_SENTENCE, Class::NotPolicy),
            ("throttle", "rate_limited", Class::NotPolicy),
            ("suspended", "session_suspended", Class::NotPolicy),
            ("hitl_pending", "tool_approval_required", Class::NotPolicy),
            ("mandate_replay", "ok", Class::NotPolicy),
            (
                "upstream_error",
                "upstream_protocol_error",
                Class::NotPolicy,
            ),
            ("deny", "a_reason_added_later", Class::Unlisted),
            ("allow", "ok", Class::Unlisted),
        ] {
            assert_eq!(classify(decision, reason), class, "{decision} {reason}");
        }
    }

    /// Unit: a hundred refusals within a minute are no flood, the hundred
    /// and first is; one a minute old has left the window.
    #[test]
    fn the_hundred_and_first_refusal_within_a_minute_is_the_flood() {
        let mut times = VecDeque::new();
        for i in 0..REFUSAL_FLOOD_MAX {
            assert!(!note(&mut times, 1_000.0 + i as f64 * 0.1));
        }
        assert!(note(&mut times, 1_010.0));
        let mut times: VecDeque<f64> = (0..REFUSAL_FLOOD_MAX).map(|_| 1_000.0).collect();
        assert!(!note(&mut times, 1_060.0), "a minute old has left");
        assert_eq!(times.len(), 1);
    }

    /// Invariant: the lists are disjoint, carry no duplicate, and each
    /// code in them is one the proxy really records (a typo would leave
    /// a reason unlisted).
    #[test]
    fn the_lists_are_disjoint_and_each_reason_is_recorded_somewhere() {
        let all: Vec<&str> = POLICY_REASONS
            .iter()
            .chain(NOT_POLICY_REASONS.iter())
            .copied()
            .collect();
        let unique: std::collections::HashSet<&str> = all.iter().copied().collect();
        assert_eq!(unique.len(), all.len(), "a reason listed twice");
        let src = [
            include_str!("main.rs"),
            include_str!("relay_recheck.rs"),
            include_str!("mission_memory.rs"),
            include_str!("request_body.rs"),
            include_str!("tool_constraints.rs"),
            include_str!("vault.rs"),
            include_str!("relay_busy.rs"),
            include_str!("upstream_http.rs"),
            include_str!("../../shared/src/mcp_mandate.rs"),
            include_str!("../../shared/src/access_guard.rs"),
        ]
        .concat();
        for r in all {
            assert!(src.contains(&format!("\"{r}")), "{r} is never recorded");
        }
    }

    /// Invariant: every policy reason that is a perimeter drift is
    /// classified as one, whatever the refused decision or detail, and
    /// so never counts; no other policy reason is.
    #[test]
    fn every_perimeter_drift_is_its_own_class() {
        for r in POLICY_REASONS {
            let drift = shared::mcp_mandate::is_perimeter_drift(r);
            for d in REFUSED_DECISIONS {
                for reason in [r.to_string(), format!("{r}: detail")] {
                    let want = if drift {
                        Class::PerimeterDrift
                    } else {
                        Class::Policy
                    };
                    assert_eq!(classify(d, &reason), want, "{d} {reason}");
                }
            }
        }
        let drifts = POLICY_REASONS
            .iter()
            .filter(|r| shared::mcp_mandate::is_perimeter_drift(r))
            .count();
        assert_eq!(drifts, 3, "the three perimeter drifts are policy reasons");
    }

    /// Invariant: a refusal H7 coalesces as retryable is never a policy
    /// refusal: an agent retrying it does not lose its visit.
    #[test]
    fn no_coalesced_retryable_reason_counts() {
        for r in crate::audit::RETRYABLE_DENY_REASONS {
            assert_eq!(classify("deny", r), Class::NotPolicy, "{r}");
        }
    }

    /// The reasons each source of a dynamic reason can give, called where
    /// it can be.
    fn dynamic_reasons() -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        out.extend(
            [
                crate::request_body::UNKNOWN_KEY,
                crate::request_body::INVALID_ID,
                crate::request_body::MISSING_ID,
                crate::request_body::PARAM_TOO_LARGE,
            ]
            .map(String::from),
        );
        out.extend(
            [
                crate::tool_constraints::ArgsRefusal::Invalid(String::new()),
                crate::tool_constraints::ArgsRefusal::Unsupported(String::new()),
            ]
            .iter()
            .map(|r| r.wire_reason().to_string()),
        );
        // `early` refusals of `handle_mcp`, and the live re-read.
        out.extend(
            [
                "tunnel_required",
                "method_not_found",
                "initialize_required",
                "session_unknown",
                "session_suspended",
                "session_terminated",
                "rate_limited",
                "server_unverifiable",
                "tool_definition_drift",
                "tool_not_allowed",
                "tool_pending_or_drift",
                crate::relay_recheck::REFUSED_WHILE_WAITING,
                crate::mission_memory::MISSION_IN_PROGRESS,
            ]
            .map(String::from),
        );
        // A vault that erred or did not answer.
        out.extend([crate::vault::VAULT_UNAVAILABLE, crate::vault::VAULT_ERROR].map(String::from));
        // Every closing sentence a visit ended on.
        out.extend([
            crate::mcp_recording::RECORDING_LIMIT_SENTENCE.to_string(),
            REFUSAL_FLOOD_SENTENCE.to_string(),
            shared::access_rule_revoke::sentence("r"),
            shared::access_rule_revoke::tool_disapproved_sentence("t", "a"),
        ]);
        // Mission steps: what access maps a refusal to, and the local check.
        out.extend(
            [
                "args_mismatch_or_precedence",
                "step_not_in_contract",
                "mode_not_supported",
                "step_inflight",
                "mission_expired",
                "pdp_unavailable",
                shared::mcp_mandate::REASON_MISSION_INTERRUPTED,
            ]
            .map(String::from),
        );
        // Plan refusals: what a Story or a Contract is refused for.
        let story = shared::mcp_mandate::parse_story(&serde_json::json!(1)).unwrap_err();
        let short = shared::mcp_mandate::parse_story(&serde_json::json!({
            "summary": "x", "context": "x", "objective": "x", "risks": "x"
        }))
        .unwrap_err();
        let contract = shared::mcp_mandate::parse_contract(&serde_json::json!(1)).unwrap_err();
        let empty = shared::mcp_mandate::parse_contract(
            &serde_json::json!({"approval": "mission", "steps": []}),
        )
        .unwrap_err();
        out.extend([story, short, contract, empty]);
        out.extend(
            [
                "require_plan_missing_contract",
                "require_plan_story_for_human",
                "call_not_in_contract_or_args_mismatch",
                "hitl_args_mismatch",
                "hitl_denied_or_exhausted",
            ]
            .map(String::from),
        );
        out
    }

    /// The arguments of each call of `f(` in `src`, split on the commas
    /// outside brackets and strings.
    fn calls(src: &str, f: &str) -> Vec<Vec<String>> {
        let mut found = Vec::new();
        for chunk in src.split(f).skip(1) {
            let (mut depth, mut in_str, mut arg, mut args) =
                (0i32, false, String::new(), Vec::new());
            let mut prev = ' ';
            for c in chunk.chars() {
                if in_str {
                    in_str = !(c == '"' && prev != '\\');
                    arg.push(c);
                } else {
                    match c {
                        '"' => {
                            in_str = true;
                            arg.push(c);
                        }
                        '(' | '[' | '{' => {
                            depth += 1;
                            arg.push(c);
                        }
                        ')' | ']' | '}' if depth == 0 => {
                            args.push(arg.trim().to_string());
                            break;
                        }
                        ')' | ']' | '}' => {
                            depth -= 1;
                            arg.push(c);
                        }
                        ',' if depth == 0 => {
                            args.push(std::mem::take(&mut arg).trim().to_string());
                        }
                        _ => arg.push(c),
                    }
                }
                prev = c;
            }
            found.push(args.into_iter().filter(|a| !a.is_empty()).collect());
        }
        found
    }

    fn production(src: &'static str, marker: &str) -> &'static str {
        src.split(marker).next().unwrap_or(src)
    }

    /// Invariant (closed list): every refusal the proxy records is
    /// classified. Each call recording a refusal passes a literal decision
    /// and reason that are classified, or a variable whose sources
    /// ([`dynamic_reasons`]) all are; a new variable fails here until its
    /// reasons are listed.
    #[test]
    fn every_refusal_the_proxy_records_is_classified() {
        let main = production(include_str!("main.rs"), "mod gwt_tests {");
        let relay = production(include_str!("relay_recheck.rs"), "#[cfg(test)]");
        let src = format!("{main}{relay}");
        // A constant passed by name reads as its value.
        let consts = [
            (
                "REFUSED_WHILE_WAITING",
                crate::relay_recheck::REFUSED_WHILE_WAITING,
            ),
            ("relay_busy::RELAY_BUSY", crate::relay_busy::RELAY_BUSY),
        ];
        let lit = |a: &str| {
            a.strip_prefix('"')
                .and_then(|a| a.strip_suffix('"'))
                .or_else(|| consts.iter().find(|(n, _)| *n == a).map(|(_, v)| *v))
                .map(str::to_string)
        };
        // The variables a reason is passed through, each fed by
        // [`dynamic_reasons`] or by a literal pair checked below. The
        // failure of a server goes with the decision `upstream_error`,
        // never counted whatever the reason.
        let known_vars = [
            "reason",
            "&reason",
            "&refusal.message",
            "wire",
            "decision",
            "e.reason_code()",
        ];
        let mut seen = 0;
        for (f, d, r) in [
            (".record_tool_call(", Some(3), 4),
            ("record_method_refusal(", Some(3), 4),
            ("refuse_plan(", None, 5),
            ("refuse_relay(", None, 6),
        ] {
            for args in calls(&src, f) {
                // The definitions, and the wrapper passing its own on.
                if args.len() <= r || args[0].starts_with("state: &") || args[0] == "session_id" {
                    continue;
                }
                seen += 1;
                let decision = match d {
                    None => Some("deny".to_string()),
                    Some(i) => lit(&args[i]),
                };
                for (value, arg) in [
                    (&decision, d.map(|i| &args[i])),
                    (&lit(&args[r]), Some(&args[r])),
                ] {
                    if let (None, Some(arg)) = (value, arg) {
                        assert!(known_vars.contains(&arg.as_str()), "{f}: {arg}");
                    }
                }
                if let (Some(d), Some(r)) = (decision, lit(&args[r])) {
                    assert_ne!(classify(&d, &r), Class::Unlisted, "{f} {d} {r}");
                }
            }
        }
        assert!(seen >= 20, "{seen} recording calls found");
        for r in dynamic_reasons() {
            for d in ["deny", "hitl_deny"] {
                assert_ne!(classify(d, &r), Class::Unlisted, "{d} {r}");
            }
        }
        // The decisions passed through a variable.
        for d in ["throttle", "suspended", "upstream_error"] {
            assert_eq!(classify(d, "rate_limited"), Class::NotPolicy);
        }
    }

    /// Invariant: every refused line goes through the flood count. The
    /// audit hub's `record_tool_call` and `record_method_refused` are
    /// called from the gateway's counting wrappers only.
    #[test]
    fn every_refusal_line_goes_through_the_flood_count() {
        let main = production(include_str!("main.rs"), "mod gwt_tests {");
        let flat: String = main.split_whitespace().collect();
        assert_eq!(
            flat.matches(".audit.record_tool_call(").count(),
            1,
            "the wrapper only"
        );
        assert_eq!(
            flat.matches(".audit.record_method_refused(").count(),
            1,
            "the wrapper only"
        );
        for other in [
            include_str!("relay_recheck.rs"),
            include_str!("sealed_step.rs"),
            include_str!("visit_policy.rs"),
        ] {
            let flat: String = other.split_whitespace().collect();
            assert!(!flat.contains(".audit.record_tool_call("));
            assert!(!flat.contains(".audit.record_method_refused("));
        }
        let wrapper = main
            .split("fn count_refusal(")
            .nth(1)
            .expect("the flood count");
        let body = &wrapper[..wrapper.find("\n    }\n").unwrap()];
        assert!(body.contains("refusal_flood::classify("), "{body}");
        assert!(body.contains("refusal_flood::REFUSAL_FLOOD"), "{body}");
    }

    proptest! {
        /// Property: whatever the order and spacing of refusals, the
        /// visit is a flood exactly when more than the limit fall within
        /// one window ending at the last one.
        #[test]
        fn a_flood_is_more_than_the_limit_within_one_window(
            gaps in proptest::collection::vec(0.0f64..2.0, 1..400),
        ) {
            let mut times = VecDeque::new();
            let mut all = Vec::new();
            let mut now = 0.0;
            for g in gaps {
                now += g;
                all.push(now);
                let flood = note(&mut times, now);
                let in_window = all
                    .iter()
                    .filter(|t| now - **t < REFUSAL_FLOOD_WINDOW_SECS)
                    .count();
                prop_assert_eq!(flood, in_window > REFUSAL_FLOOD_MAX);
                prop_assert_eq!(times.len(), in_window);
            }
        }
    }
}
