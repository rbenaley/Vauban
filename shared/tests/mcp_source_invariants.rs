//! Source pins for the MCP architecture rules (MCP Arch, skill `mcp.md`).
//! Each test names the rule it guards; a failure means a refactor moved a
//! decision across a trust boundary, not that a string changed.
#![allow(clippy::expect_used, clippy::panic)]

const ACCESS_PDP: &str = include_str!("../../vauban-access/src/mcp_pdp.rs");
const PROXY_MAIN: &str = include_str!("../../vauban-proxy-mcp/src/main.rs");
const WEB_CONNECT: &str = include_str!("../../vauban-web/src/handlers/web/mcp.rs");
const WEB_API_OPEN: &str = include_str!("../../vauban-web/src/handlers/api/mcp_sessions.rs");
const WEB_DRIFT: &str = include_str!("../../vauban-web/src/services/mcp_drift.rs");
const LAB_LINT: &str = include_str!("../../vauban-proxy-mcp/scripts/check_mcp_no_lab_escape.sh");

/// Web sources that decide, open or relay MCP work.
const WEB_MCP: &[(&str, &str)] = &[
    ("handlers/web/mcp.rs", WEB_CONNECT),
    ("handlers/api/mcp_sessions.rs", WEB_API_OPEN),
    ("services/mcp_drift.rs", WEB_DRIFT),
    (
        "handlers/web/mcp_hitl.rs",
        include_str!("../../vauban-web/src/handlers/web/mcp_hitl.rs"),
    ),
    (
        "services/mcp_session.rs",
        include_str!("../../vauban-web/src/services/mcp_session.rs"),
    ),
    (
        "services/mcp_control.rs",
        include_str!("../../vauban-web/src/services/mcp_control.rs"),
    ),
    (
        "services/mcp_recheck.rs",
        include_str!("../../vauban-web/src/services/mcp_recheck.rs"),
    ),
    (
        "ipc/proxy_mcp.rs",
        include_str!("../../vauban-web/src/ipc/proxy_mcp.rs"),
    ),
];

/// Production part of a source file: everything before its test module.
fn prod(src: &str) -> &str {
    let cut = src
        .match_indices("#[cfg(test)]\nmod ")
        .find(|(i, _)| src[*i..].lines().nth(1).is_some_and(|l| l.ends_with('{')))
        .map_or(src.len(), |(i, _)| i);
    &src[..cut]
}

fn body<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
    let from = src.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let to = src[from..].find(end).map_or(src.len(), |n| from + n);
    &src[from..to]
}

#[test]
fn mcp_shared_sources_do_not_interpolate_untrusted_input() {
    for name in ["mcp_policy.rs", "mcp_mandate.rs", "mcp_drift_iam.rs"] {
        let src = match name {
            "mcp_policy.rs" => include_str!("../src/mcp_policy.rs"),
            "mcp_mandate.rs" => include_str!("../src/mcp_mandate.rs"),
            "mcp_drift_iam.rs" => include_str!("../src/mcp_drift_iam.rs"),
            _ => unreachable!(),
        };
        assert!(
            !src.contains("SELECT ") && !src.contains(".replace("),
            "{name} must not build a query or template from external input"
        );
    }
}

/// PDP in `vauban-access`, proxies are PEPs: the Mission Seal engine is
/// driven by access; the proxy asks it per call; web never evaluates a step.
#[test]
fn mission_seal_pdp_lives_in_access() {
    let pdp = prod(ACCESS_PDP);
    assert!(pdp.contains("check_step("), "access must run CheckStep");
    assert!(
        pdp.contains("seal_mandate("),
        "access must seal the mandate"
    );
    let pep = body(
        PROXY_MAIN,
        "async fn pdp_check_via_access(",
        "\n/// HITL / Mission Seal for `tools/call`.",
    );
    assert!(
        pep.contains("check_step_owned(state, guard, sess, &step, args, &sealed_digest, now)"),
        "the proxy PEP must ask access per tools/call"
    );
    let owned = body(PROXY_MAIN, "async fn check_step_owned(", "\n}\n");
    assert!(
        owned.contains(".check_step_authorized(sid, step.run(), tool, &sent, now)")
            && owned.contains("StepOutcome::NotSent"),
        "an Allow whose request is gone is given back"
    );
    for (name, src) in WEB_MCP {
        let src = prod(src);
        for engine in ["check_step(", "seal_mandate(", "commit_step_result("] {
            assert!(!src.contains(engine), "web {name} must not run {engine}");
        }
    }
}

/// Rule tool columns hold approved names only, and vauban-access is the
/// authority: every rule write takes the rule-tools lock, validates the
/// names against the approved catalogue, then writes the validated columns;
/// the prune takes the same lock; boot runs a full prune once the virtual
/// group is resolved.
#[test]
fn rule_tool_writes_are_validated_and_pruned_in_access() {
    let handlers = prod(include_str!("../../vauban-access/src/handlers.rs"));
    for (start, end) in [
        (
            "async fn handle_create_access_rule(",
            "\nfn rule_tool_columns(",
        ),
        (
            "async fn handle_update_access_rule(",
            "\nasync fn handle_delete_access_rule(",
        ),
    ] {
        let b = body(handlers, start, end);
        let lock = b
            .find("lock_rule_tools(conn)")
            .unwrap_or_else(|| panic!("{start} must lock"));
        let check = b
            .find("validate_rule_tools(conn, data.asset_group_id, &tool_cols)")
            .unwrap_or_else(|| panic!("{start} must validate"));
        let write = b
            .find("access_rules::mcp_allowed_tools.eq(allow)")
            .unwrap_or_else(|| panic!("{start} must write the validated columns"));
        assert!(
            lock < check && check < write,
            "{start}: lock, validate, then write"
        );
        assert!(
            !b.contains("pg_text_array(&data.mcp_"),
            "{start} must not write unvalidated tool columns"
        );
    }

    let rule_tools = prod(include_str!("../../vauban-access/src/mcp_rule_tools.rs"));
    let prune = body(
        rule_tools,
        "pub async fn prune_mcp_rule_tools(",
        "\npub async fn prune_at_boot(",
    );
    let lock = prune
        .find("lock_rule_tools(conn)")
        .expect("prune must lock");
    let load = prune
        .find("query.load(conn)")
        .expect("prune loads the rules");
    assert!(lock < load, "the prune reads the rules under the lock");
    assert!(prune.contains("prune_rule_tools(cols.clone(), &approved)"));
    assert!(rule_tools.contains("RULE_TOOLS_NOT_APPROVED"));

    let main = include_str!("../../vauban-access/src/main.rs");
    let virt = main
        .find("virtual_group::init_or_die(&pool)")
        .expect("access resolves the virtual group at boot");
    let boot = main
        .find("mcp_rule_tools::prune_at_boot(&pool)")
        .expect("access prunes rule tools at boot");
    assert!(virt < boot, "the boot prune needs the virtual group id");

    let policy = include_str!("../src/mcp_policy.rs");
    assert!(
        policy.contains("pub fn rule_tools_outside")
            && policy.contains("pub fn prune_rule_tools")
            && policy.contains("pub const RULE_TOOLS_NOT_APPROVED"),
        "the approved-only check lives in one shared copy"
    );
}

/// Recording E: the intent line is synced before any upstream byte, and a
/// failed sync refuses the call instead of relaying it.
#[test]
fn recording_intent_is_synced_before_the_relay() {
    let handler = body(
        PROXY_MAIN,
        "async fn handle_mcp(",
        "\nfn appliance_session_ttl_secs",
    );
    let intent = handler
        .find("record_tool_call_intent(")
        .expect("handle_mcp must record the intent");
    let relay = handler
        .find("post_json_on_brokered_fd(")
        .expect("handle_mcp relays on the brokered FD");
    assert!(intent < relay, "intent must be written before the relay");
    let refusal = &handler[intent..relay];
    assert!(
        refusal.contains("tools/call not sent") && refusal.contains("recording_sync_failed"),
        "a failed intent sync must refuse the call"
    );
}

/// Justification is always 10..1000 characters after trim, through one
/// seam for both hop-1 paths (Connect UI and `/api/v1`).
#[test]
fn justification_bounds_have_one_seam() {
    let api = prod(WEB_API_OPEN);
    assert!(api.contains("const JUSTIFICATION_MIN: usize = 10;"));
    assert!(api.contains("const JUSTIFICATION_MAX: usize = 1000;"));
    assert!(api.contains("raw.trim().chars().count()"));
    let connect = prod(WEB_CONNECT);
    assert!(connect.contains("mcp_justification_accepted(&justification)"));
    assert!(
        !connect.contains("justification.len()"),
        "byte length is not character length"
    );
}

/// A drift sanction is announced to the audit and stops when the audit
/// refuses it: `if !announce(state, AuditEventType::<event>, &details).await
/// { <stop> }` with only `stop` in the block, and `apply` (the write) only
/// after it, on the path that follows the gate: in the same block as the
/// gate (not inside a branch, closure, comment or string, not after that
/// block closed) and with no unconditional `return` between them. A
/// discarded announce, a refusal that falls through, a write before the
/// gate or a write the path after the gate may not reach are each an error.
fn audited_first(src: &str, event: &str, stop: &str, apply: &str) -> Result<(), String> {
    let gate = format!("if !announce(state, AuditEventType::{event}, &details).await {{");
    let at = src
        .find(&gate)
        .ok_or_else(|| format!("{event}: no `{gate}` gate"))?;
    let after = &src[at + gate.len()..];
    let end = after
        .find('}')
        .ok_or_else(|| format!("{event}: gate block not closed"))?;
    let block = after[..end].trim();
    if block != stop {
        return Err(format!(
            "{event}: a refused announce must `{stop}`, found `{block}`"
        ));
    }
    if src[..at].contains(apply) {
        return Err(format!("{event}: `{apply}` before the announce"));
    }
    match first_on_path(&after[end + 1..], apply) {
        Path::Reached => Ok(()),
        Path::Left => Err(format!(
            "{event}: the path after the announce returns before `{apply}`"
        )),
        Path::Missing => Err(format!(
            "{event}: `{apply}` not on the path after the announce (same block)"
        )),
    }
}

/// What the path after a gate meets first.
enum Path {
    /// `apply`, at the gate's own block depth.
    Reached,
    /// An unconditional `return` at that depth.
    Left,
    /// The block closed (or the source ended) first.
    Missing,
}

/// Where the comment, string, raw string or char literal that starts at
/// `i` ends, `None` when none starts there.
fn skip_literal(rest: &str, i: usize) -> Option<usize> {
    let bytes = rest.as_bytes();
    let tail = rest.get(i..)?;
    let ident_before = rest[..i]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_');
    // A char literal such as '{' or '"' (or an escaped one, '\'').
    if bytes[i] == b'\'' {
        if bytes.get(i + 2) == Some(&b'\'') {
            return Some(i + 3);
        }
        if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
            return Some(i + 4);
        }
        return None;
    }
    if tail.starts_with("//") {
        return Some(i + tail.find('\n').unwrap_or(tail.len()));
    }
    if tail.starts_with("/*") {
        return Some(i + tail.find("*/").map_or(tail.len(), |n| n + 2));
    }
    // A raw string: r"..", r#".."#, br#".."# (no escapes inside).
    let raw = tail.strip_prefix("br").or_else(|| tail.strip_prefix('r'));
    if let Some(after_r) = raw.filter(|_| !ident_before) {
        let hashes = after_r.len() - after_r.trim_start_matches('#').len();
        if after_r[hashes..].starts_with('"') {
            let open = tail.len() - after_r.len() + hashes + 1;
            let close = format!("\"{}", "#".repeat(hashes));
            return Some(
                tail[open..]
                    .find(&close)
                    .map_or(rest.len(), |n| i + open + n + close.len()),
            );
        }
    }
    if bytes[i] == b'"' {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] != b'"' {
            j += if bytes[j] == b'\\' { 2 } else { 1 };
        }
        return Some(j + 1);
    }
    None
}

/// The index just past the `}` closing the block opened at `open`.
fn block_end(rest: &str, open: usize) -> usize {
    let bytes = rest.as_bytes();
    let (mut depth, mut i) = (0usize, open);
    while i < bytes.len() {
        if let Some(next) = skip_literal(rest, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// The statement around `i` at its own depth, from its start to `i`.
fn statement_head(rest: &str, i: usize) -> &str {
    let start = rest[..i].rfind([';', '{', '}']).map_or(0, |n| n + 1);
    &rest[start..i]
}

/// What runs its step at least once, and how many `|` its arguments hold up
/// to that step: `sanction_until_told` takes a closure of its own first.
const RETRIES: [(&str, &[usize]); 2] = [("until_done(", &[2]), ("sanction_until_told(", &[2, 4])];

/// Whether the block opened at `open` is the step of one of [`RETRIES`] that
/// is awaited where it stands.
fn retried_here(rest: &str, open: usize) -> bool {
    let head = statement_head(rest, open).trim_end();
    let head = head.strip_suffix("async").unwrap_or(head).trim_end();
    let Some((before, args, bars)) = RETRIES.iter().find_map(|(name, bars)| {
        let (before, args) = head.split_once(name)?;
        Some((before, args, bars))
    }) else {
        return false;
    };
    let awaited = rest[block_end(rest, open)..]
        .trim_start()
        .trim_start_matches(',')
        .trim_start()
        .strip_prefix(')')
        .is_some_and(|after| after.trim_start().starts_with(".await"));
    !before.contains(['(', '|'])
        && bars.contains(&args.matches('|').count())
        && args.ends_with("||")
        && awaited
}

/// Walk `rest` (the code right after the gate's block) at the depth of the
/// gate's block: nested blocks, comments and string literals (raw ones
/// too) are skipped, the walk stops when that block closes. A block that
/// always runs where it stands (`async { .. }.await`, a bare `{ .. }`
/// statement or `= { .. }` expression) is part of the path, and so is the
/// step of an awaited `until_done(what, waits, || { .. }).await` or
/// `sanction_until_told(what, away, || { .. }).await`, which always runs its
/// step at least once; a branch,
/// loop or closure body, an async block that is not awaited where it
/// stands (kept for later, spawned) is not. A write in a brace-less
/// closure (`|| x.apply(..)`) or after `||` is not on the path either, and
/// a `return` anywhere on the path leaves it.
fn first_on_path(rest: &str, apply: &str) -> Path {
    let bytes = rest.as_bytes();
    // One entry per open block: whether it is part of the path.
    let mut frames: Vec<bool> = Vec::new();
    let on_path = |frames: &[bool]| frames.iter().all(|f| *f);
    let mut i = 0;
    while i < bytes.len() {
        let Some(tail) = rest.get(i..) else {
            i += 1;
            continue;
        };
        if let Some(next) = skip_literal(rest, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'{' => {
                let before = rest[..i].trim_end();
                let is_async = before.ends_with("async") || before.ends_with("async move");
                let awaited_here = || {
                    rest[block_end(rest, i)..]
                        .trim_start()
                        .starts_with(".await")
                };
                frames.push(if retried_here(rest, i) {
                    true
                } else if is_async {
                    awaited_here()
                } else {
                    before.is_empty() || before.ends_with(['=', ';', '{', '}'])
                });
            }
            b'}' => {
                if frames.pop().is_none() {
                    return Path::Missing;
                }
            }
            _ if on_path(&frames) && tail.starts_with(apply) => {
                // Inside a closure without braces, or behind `||`: may never run.
                return if statement_head(rest, i).contains('|') {
                    Path::Missing
                } else {
                    Path::Reached
                };
            }
            _ if on_path(&frames)
                && tail.starts_with("return")
                && !rest[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
                && !tail[6..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_') =>
            {
                return Path::Left;
            }
            _ => {}
        }
        i += 1;
    }
    Path::Missing
}

/// The checker refuses each regressed form.
#[test]
fn audited_first_refuses_the_regressed_forms() {
    let event = "GroupMemberRemoved";
    let apply = ".remove_group_member(gid, session.user_id)";
    let good = "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    x.remove_group_member(gid, session.user_id)";
    assert_eq!(audited_first(good, event, "return false;", apply), Ok(()));
    // A conditional return or a nested block before the write is still a path to it.
    let branchy = "fn f() {\n    if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    if skip { return true; }\n    let s = \"}\"; // }\n    match x.remove_group_member(gid, session.user_id).await {\n        Ok(_) => {}\n    }\n}";
    assert_eq!(
        audited_first(branchy, event, "return false;", apply),
        Ok(())
    );
    // A block awaited where it stands runs on the path.
    let awaited = "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let done = async {\n        x.remove_group_member(gid, session.user_id)\n    }\n    .await;";
    assert_eq!(
        audited_first(awaited, event, "return false;", apply),
        Ok(())
    );
    // The step of an awaited retry runs at least once.
    let gate = "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    ";
    for step in ["|| {", "|| async {"] {
        let retried = format!(
            "{gate}match until_done(\"x\", &WAITS, {step} x.remove_group_member(gid, session.user_id) }})\n    .await {{}}"
        );
        assert_eq!(
            audited_first(&retried, event, "return false;", apply),
            Ok(())
        );
    }
    for away in ["is_away", "|(_, left): &(String, bool)| *left"] {
        let told = format!(
            "{gate}let removal = sanction_until_told(\"x\", {away}, || async {{ x.remove_group_member(gid, session.user_id) }},\n    )\n    .await;"
        );
        assert_eq!(audited_first(&told, event, "return false;", apply), Ok(()));
    }
    // Kept for later, spawned, or behind another closure: it may not.
    for kept in [
        "let later = sanction_until_told(\"x\", |e| away(e), || async { x.remove_group_member(gid, session.user_id) });",
        "tokio::spawn(sanction_until_told(\"x\", is_away, || async { x.remove_group_member(gid, session.user_id) })).await;",
        "let later = || sanction_until_told(\"x\", is_away, || async { x.remove_group_member(gid, session.user_id) }).await;",
        "sanction_until_told(\"x\", |e| { x.remove_group_member(gid, session.user_id) }, step).await;",
        "let later = until_done(\"x\", &WAITS, || { x.remove_group_member(gid, session.user_id) });",
        "tokio::spawn(until_done(\"x\", &WAITS, || { x.remove_group_member(gid, session.user_id) })).await;",
        "let later = || until_done(\"x\", &WAITS, || { x.remove_group_member(gid, session.user_id) }).await;",
    ] {
        let kept = format!("{gate}{kept}");
        assert!(
            audited_first(&kept, event, "return false;", apply).is_err(),
            "{kept}"
        );
    }
    for bad in [
        // The verdict discarded.
        "announce(state, AuditEventType::GroupMemberRemoved, &details).await;\n    x.remove_group_member(gid, session.user_id)",
        "let _ = announce(state, AuditEventType::GroupMemberRemoved, &details).await;\n    x.remove_group_member(gid, session.user_id)",
        // A refusal that only logs, then writes.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        tracing::warn!(\"refused\");\n    }\n    x.remove_group_member(gid, session.user_id)",
        // Written before the gate.
        "x.remove_group_member(gid, session.user_id);\n    if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    x.remove_group_member(gid, session.user_id)",
        // Gated, but the write is gone.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }",
        // The write only on one branch after the gate.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    if rare {\n        x.remove_group_member(gid, session.user_id)\n    }",
        // The write only inside a closure that may never run.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let later = || { x.remove_group_member(gid, session.user_id) };",
        // The write only in a comment.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    // x.remove_group_member(gid, session.user_id)",
        // The write only in a string.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let s = \"x.remove_group_member(gid, session.user_id)\";",
        // The write after the block that holds the gate has closed.
        "{\n    if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n}\nfn other() {\n    x.remove_group_member(gid, session.user_id)\n}",
        // The path leaves before the write.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    return true;\n    x.remove_group_member(gid, session.user_id)",
        // An async block kept for later, never awaited where it stands.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let later = async { x.remove_group_member(gid, session.user_id) };",
        // A closure without braces that may never run.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let later = || x.remove_group_member(gid, session.user_id);",
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let later = move |g| x.remove_group_member(gid, session.user_id);",
        // Spawned: it runs on its own, maybe never before the caller returns.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    tokio::spawn(async move { x.remove_group_member(gid, session.user_id) });",
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    tokio::spawn(async move { x.remove_group_member(gid, session.user_id) }).await;",
        // A return inside a block on the path leaves it before the write.
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    {\n        return true;\n    }\n    x.remove_group_member(gid, session.user_id)",
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let done = async {\n        return;\n        x.remove_group_member(gid, session.user_id)\n    }\n    .await;",
        // The write only in a raw string (its quotes are not the end).
        "if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {\n        return false;\n    }\n    let s = r#\"\" x.remove_group_member(gid, session.user_id) \"\"#;",
    ] {
        assert!(
            audited_first(bad, event, "return false;", apply).is_err(),
            "{bad}"
        );
    }
}

/// IAM suspension after a perimeter drift removes group membership, each
/// removal announced to the audit first and refused when the audit refuses;
/// it never deactivates the account (that is the revocation knob).
#[test]
fn drift_suspension_removes_group_membership() {
    let src = prod(WEB_DRIFT);
    let suspend = body(src, "async fn cut_and_sanction(", "    match iam {");
    assert!(suspend.contains("let suspends = iam == McpDriftIam::SuspendGroup;"));
    assert!(suspend.contains("= if suspends { group_ids } else { &[] };"));
    assert!(suspend.contains("for gid in taken {"));
    assert!(suspend.contains("remove_group_audited(state, session, user_uuid, *gid)"));
    assert!(!suspend.contains("is_active") && !suspend.contains("is_deleted"));
    let removal = body(
        src,
        "async fn remove_group_audited(",
        "async fn apply_revoke_opener_key(",
    );
    audited_first(
        removal,
        "GroupMemberRemoved",
        "return false;",
        ".remove_drifted_member(gid, session.user_id)",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(!removal.contains("is_active") && !removal.contains("is_deleted"));
}

/// The opener key is revoked only after the audit accepted the revocation.
#[test]
fn drift_key_revoke_is_audited_first() {
    let src = prod(WEB_DRIFT);
    let revoke = body(
        src,
        "async fn apply_revoke_opener_key(",
        "\nasync fn apply_soft_delete_user(",
    );
    audited_first(
        revoke,
        "ApiKeyRevoked",
        "return;",
        "run_serializable::<bool, _>(",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    // The one write of the key is in that transaction.
    let write = ".set(crate::services::api_key_lifecycle::revoked_now())";
    let (before, transaction) = revoke
        .split_once("run_serializable::<bool, _>(")
        .expect("one transaction");
    assert!(!before.contains(write) && transaction.contains(write));
    assert_eq!(src.matches(write).count(), 1);
}

/// Revocation is a soft delete (tombstone + purge memberships), applied
/// only after the audit accepted it; users are never hard-deleted.
#[test]
fn drift_revocation_soft_deletes_the_user() {
    let src = prod(WEB_DRIFT);
    let revoke = body(
        src,
        "async fn apply_soft_delete_user(",
        "\nasync fn resolve_drift_iam(",
    );
    audited_first(
        revoke,
        "UserDeleted",
        "return;",
        "run_serializable::<bool, _>(",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(revoke.contains("users::is_deleted.eq(true)"));
    assert!(revoke.contains("diesel::delete(user_groups::table"));
    assert!(revoke.contains("check_last_active_superuser("));
    assert!(!src.contains("diesel::delete(users::table"));
}

/// `access_rules.priority` sorts lists; no MCP decision reads it
/// (Allow = intersection, HITL / plan = union, drift IAM = max severity).
#[test]
fn mcp_decisions_never_read_priority() {
    let deciders = [
        ("vauban-access/src/mcp_pdp.rs", prod(ACCESS_PDP)),
        (
            "shared/src/mcp_policy.rs",
            include_str!("../src/mcp_policy.rs"),
        ),
        (
            "shared/src/mcp_drift_iam.rs",
            include_str!("../src/mcp_drift_iam.rs"),
        ),
        ("vauban-web/src/services/mcp_drift.rs", prod(WEB_DRIFT)),
    ];
    for (name, src) in deciders {
        assert!(
            !src.contains("priority"),
            "{name} must not decide on priority"
        );
    }
    for (name, src) in WEB_MCP {
        assert!(
            !prod(src).contains("access_rules::priority"),
            "web {name} must not read access_rules.priority"
        );
    }
}

/// The lab auto-approve escape stays banned, and the lint that bans it
/// keeps its needle.
#[test]
fn lab_auto_approve_stays_forbidden() {
    assert!(LAB_LINT.contains("'MCP_LAB_AUTO_APPROVE'"));
    assert!(!PROXY_MAIN.contains(concat!("MCP_LAB_", "AUTO_APPROVE")));
    for (name, src) in WEB_MCP {
        assert!(
            !src.contains(concat!("MCP_LAB_", "AUTO_APPROVE")),
            "web {name}"
        );
    }
}

/// The MCP tool whitelist has one author, vauban-access: web asks it over
/// IPC and never recomputes the intersection itself.
#[test]
fn web_never_computes_the_mcp_whitelist() {
    for (name, src) in WEB_MCP {
        assert!(
            !prod(src).contains("effective_callable_tools"),
            "web {name} must ask vauban-access for the whitelist"
        );
    }
    let session = prod(include_str!("../../vauban-web/src/services/mcp_session.rs"));
    assert!(session.contains("compute_mcp_effective_tools"));
    for (name, src) in [
        ("handlers/web/mcp.rs", WEB_CONNECT),
        ("handlers/api/mcp_sessions.rs", WEB_API_OPEN),
    ] {
        assert!(
            prod(src).contains("effective_tools_from_access("),
            "{name} must pre-check tools through vauban-access"
        );
    }
}

/// Recording solution E: an MCP recording replays in the asciinema player
/// from its `session.cast` mirror, never in the RDP video player.
#[test]
fn mcp_recording_plays_in_the_asciinema_player() {
    let play_rs = prod(include_str!(
        "../../vauban-web/src/templates/sessions/recording_play.rs"
    ));
    let uses = body(play_rs, "pub fn uses_asciinema", "\n    }");
    assert!(
        uses.contains("is_mcp()") && uses.contains("is_ssh()"),
        "uses_asciinema must cover SSH and MCP"
    );
    assert!(body(play_rs, "pub fn is_mcp", "\n    }").contains("\"mcp\""));

    let play_html = include_str!("../../vauban-web/templates/sessions/recording_play.html");
    let player = body(play_html, "<!-- Player Container -->", "<video");
    assert!(
        player.contains("{% if recording.uses_asciinema() %}"),
        "the player branch must be chosen by uses_asciinema(), before any <video>"
    );
    assert!(player.contains("/session.cast"));

    let sessions = include_str!("../../vauban-web/src/handlers/web/sessions.rs");
    let serve = body(sessions, "pub async fn serve_ssh_recording", "\n}\n");
    assert!(serve.contains("session.cast"));
    assert!(
        !serve.contains("SessionType::Ssh"),
        "the cast route must serve MCP casts too (no SSH-only filter)"
    );
    assert_eq!(serve.matches("session_type ==").count(), 1);
    let mcp = body(serve, "session_type == SessionType::Mcp", "\n    }\n");
    assert!(
        mcp.contains("mcp_evidence::body(") && mcp.contains("Part::Replay"),
        "an MCP cast leaves only once compared with its seal"
    );
}

/// A sealed step is settled by name, never "whatever is in flight": the
/// proxy settles through one closure that carries the digest the step was
/// allowed under, and only a call that never left Vauban gives it back.
#[test]
fn sealed_steps_are_settled_by_the_digest_they_were_allowed_under() {
    let proxy = prod(PROXY_MAIN);
    for legacy in [
        "rollback_inflight(",
        "settle_inflight(",
        "commit_step_result(",
    ] {
        assert!(!proxy.contains(legacy), "proxy must not call {legacy}");
    }
    assert_eq!(
        proxy.matches("finalize_mandate_upstream(").count(),
        1,
        "one definition; the calls live in the sealed-step guard"
    );
    let guard = prod(include_str!("../../vauban-proxy-mcp/src/sealed_step.rs"));
    assert_eq!(
        guard.matches("finalize_mandate_upstream(").count(),
        2,
        "settle and drop, nothing else"
    );
    assert!(
        proxy.contains(".settle(if e.never_sent() {"),
        "an upstream error gives the step back only when the call never left"
    );
    let access = prod(include_str!("../../vauban-access/src/mcp_pdp.rs"));
    for verb in ["fn commit(", "fn rollback(", "fn settle("] {
        let b = body(access, verb, "\n}\n");
        assert!(
            b.contains("settle_inflight(") || b.contains("settle_run("),
            "access {verb} must go through the settle engine"
        );
    }
}

const WEB_TOOL_DRIFT: &str = include_str!("../../vauban-web/src/services/mcp_tool_drift.rs");
const WEB_CONTEST: &str = include_str!("../../vauban-web/src/services/access_contestation.rs");
const WEB_RECHECK: &str = include_str!("../../vauban-web/src/services/mcp_recheck.rs");
const WEB_IDENTITY_KEY: &str = include_str!("../../vauban-web/src/services/mcp_identity_key.rs");
const WEB_HITL: &str = include_str!("../../vauban-web/src/handlers/web/mcp_hitl.rs");

/// `first` appears in `src`, and before `then` (which appears too).
fn comes_before(name: &str, src: &str, first: &str, then: &str) {
    let a = src
        .find(first)
        .unwrap_or_else(|| panic!("{name}: no `{first}`"));
    let b = src
        .find(then)
        .unwrap_or_else(|| panic!("{name}: no `{then}`"));
    assert!(a < b, "{name}: `{first}` must come before `{then}`");
}

/// An MCP action is audited through the confirmed path before it is
/// written (MCP Arch §13, "audited first"): the drift quarantine, every
/// contestation step, a cut's decision, a legacy key's sealing,
/// a supervisor's HITL decision (web, then proxy) and a resume. None of
/// them uses the fire-and-forget emit, and none discards the verdict.
#[test]
fn mcp_actions_are_audited_before_they_are_written() {
    let drift = body(
        prod(WEB_TOOL_DRIFT),
        "pub async fn handle_drift(",
        "\npub const UNVERIFIABLE_CHANGE_TOOL",
    );
    comes_before("drift", drift, "audit::announce(", "replace_config(");
    assert!(!drift.contains("emit_audit("), "drift: fire-and-forget");

    let contest = prod(WEB_CONTEST);
    assert!(!contest.contains("let _ = emit_audit_critical"));
    assert!(!contest.contains("services::emit_audit("));
    for (name, start, end, gate, write) in [
        (
            "open",
            "pub async fn open_contestation(",
            "\npub const CONTESTATION_AUDIT_REFUSED",
            "announce(state, event(true), || event(false))",
            "diesel::insert_into(",
        ),
        (
            "claim",
            "pub async fn claim_contestation(",
            "\npub async fn uphold_contestation(",
            "audit_claim_change(state, &row, \"claimed\"",
            "diesel::update(",
        ),
        (
            "decide",
            "\nasync fn resolve(",
            "\npub fn resolved_audit_details(",
            "announce(state, resolved_event(true), || resolved_event(false))",
            "diesel::update(",
        ),
        (
            "release",
            "pub async fn release_expired_claims(",
            "\npub async fn take_over_contestation(",
            "audit_claim_change(state, &row, \"expired\"",
            "diesel::update(",
        ),
        (
            "take over",
            "pub async fn take_over_contestation(",
            "\npub async fn load_session_by_uuid(",
            "\"taken_over\"",
            "diesel::update(",
        ),
        (
            "restore",
            "\nasync fn restore_groups(",
            "\npub const RESTORE_ACTION",
            "announce(state, event(Some(true)), || event(Some(false)))",
            ".add_group_member(",
        ),
    ] {
        comes_before(name, body(contest, start, end), gate, write);
    }

    // A cut ends the visit at once and writes no decision; the decision is
    // written in one place, after its line.
    let recheck = prod(WEB_RECHECK);
    let cut = body(
        recheck,
        "pub(crate) async fn terminate_mcp_with_actor(",
        "\npub(crate) async fn decide_or_defer(",
    );
    assert!(!cut.contains("proxy_sessions::decision_id.eq("));
    assert!(!cut.contains("emit_mcp_access_decision"));
    assert_eq!(
        recheck.matches("proxy_sessions::decision_id.eq(").count(),
        1
    );
    let decided = body(
        recheck,
        "\nasync fn decide_cuts(",
        "\npub fn spawn_recheck(",
    );
    comes_before("decision", decided, "audit::announce(", "diesel::update(");

    let seal = body(
        prod(WEB_IDENTITY_KEY),
        "pub async fn seal_missing_identity_key(",
        "\npub const SEAL_ACTION",
    );
    comes_before("seal", seal, "audit::announce(", "diesel::update(");
    assert!(!seal.contains("services::emit_audit("));

    let web_hitl = body(
        prod(WEB_HITL),
        "async fn decide_web(",
        "\nfn sanitize_story_field(",
    );
    comes_before("hitl web", web_hitl, "audit_hitl_decision(", "hitl_decide(");

    let requests = prod(include_str!("../../vauban-proxy-mcp/src/hitl_requests.rs"));
    let decide = body(requests, "async fn decide(", "\n}\n");
    for applied in ["pdp_mirror_seal(", "= apply("] {
        comes_before("hitl proxy", decide, ".record_hitl_decided(", applied);
    }
    // Nothing but `apply` changes the visit.
    let apply = body(requests, "\nfn apply(", "\n}\n");
    for write in ["p.status = status", "sess.mandate = Some("] {
        assert_eq!(requests.matches(write).count(), 1, "{write}");
        assert!(apply.contains(write), "{write}");
    }
    assert_eq!(requests.matches("= apply(").count(), 1);
    let resume = body(
        prod(PROXY_MAIN),
        "async fn resume_session(",
        "\n    fn resume_recours_available(",
    );
    comes_before(
        "resume",
        resume,
        ".record_session_resumed(",
        "sess.suspended = false",
    );
}

/// ADR 015: the identity a server verifies is the composite signature of
/// RFC 10073 and nothing else. No path signs it with Ed25519 alone, with the
/// private construction of the session token, or takes a former seed over;
/// and a token that cannot be signed stops the request.
#[test]
fn the_forwarded_identity_is_signed_by_composite_sig_only() {
    let code = |src: &str| -> String {
        let lines = src.lines().filter(|l| !l.trim_start().starts_with("//"));
        lines.collect::<Vec<_>>().join("\n")
    };
    let signer = code(prod(include_str!(
        "../../vauban-proxy-mcp/src/identity_jwt.rs"
    )));
    let keys = code(prod(WEB_IDENTITY_KEY));
    for (name, src) in [("proxy", &signer), ("web", &keys)] {
        assert!(src.contains("composite_sig::"), "{name}");
        for other in ["ed25519_dalek", "ml_dsa", "hybrid_sig", "EdDSA", "[u8; 32]"] {
            assert!(!src.contains(other), "{name}: `{other}`");
        }
    }
    assert!(signer.contains(r#"{"alg":"VAUBAN-ML-DSA-65-Ed25519","typ":"JWT"}"#));
    assert_eq!(signer.matches(".sign(").count(), 1, "one place signs");
    assert!(
        !signer.contains("unwrap_or_default"),
        "never an empty token"
    );
    assert!(
        !signer.contains("info!") && !signer.contains("debug!"),
        "nothing logged"
    );

    let sent = prod(include_str!("../../vauban-proxy-mcp/src/upstream_http.rs"));
    let request = body(sent, "\n    fn request(", "\n    }\n");
    comes_before(
        "request",
        request,
        "signer.token(unix_now()).map_err(",
        "VAUBAN_IDENTITY, v",
    );

    // The session token keeps its own construction.
    let token = code(prod(include_str!("../src/session_token/mod.rs")));
    assert!(!token.contains("composite_sig"));
}
