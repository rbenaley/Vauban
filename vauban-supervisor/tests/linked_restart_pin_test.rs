//! Source-shape pins for the linked-restart / PipeStore contract (0.9.43).
//!
//! A first-match `get_linked_services` plus a local `new_pipes` HashMap
//! that is dropped at the end of `respawn_linked_group` is the production
//! incident class (stale fd numbers, SSH+RDP dead after the second
//! restart). These greps keep the repair from drifting.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

const SUPERVISOR_MAIN: &str = include_str!("../src/main.rs");

fn prod_source() -> &'static str {
    SUPERVISOR_MAIN
        .split("#[cfg(test)]")
        .next()
        .expect("production source before cfg(test)")
}

fn fn_body<'a>(src: &'a str, signature: &str) -> &'a str {
    let start = src
        .find(signature)
        .unwrap_or_else(|| panic!("`{signature}` must exist in source"));
    let rest = &src[start..];
    let end = rest[1..].find("\nfn ").map(|i| i + 1).unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn no_first_match_get_linked_services() {
    let prod = prod_source();
    assert!(
        !prod.contains("fn get_linked_services"),
        "get_linked_services (first-match) must not exist; use linked_closure"
    );
    assert!(
        !prod.contains(".find(|group|"),
        "linked-group lookup must not first-match with .find(|group|"
    );
}

#[test]
fn respawn_linked_group_takes_pipe_store() {
    let body = fn_body(SUPERVISOR_MAIN, "fn respawn_linked_group(");
    assert!(
        body.contains("pipe_store: &mut PipeStore"),
        "respawn_linked_group must take &mut PipeStore"
    );
    assert!(
        !body.contains("HashMap<(Service, Service), (IpcChannel, IpcChannel)>"),
        "main.rs must not allocate a local topology HashMap"
    );
}

#[test]
fn service_pipes_only_via_derive() {
    let run = fn_body(SUPERVISOR_MAIN, "fn run_supervisor(");
    assert!(
        run.contains("derive_service_pipes("),
        "run_supervisor must build service_pipes via derive_service_pipes"
    );
    let linked = fn_body(SUPERVISOR_MAIN, "fn respawn_linked_group(");
    assert!(
        linked.contains("derive_service_pipes("),
        "respawn_linked_group must rebuild via derive_service_pipes"
    );
    assert!(
        !linked.contains("service_pipes.insert("),
        "respawn_linked_group must not insert hand-built ServicePipes"
    );
}

#[test]
fn respawn_decision_references_exit_code_respawn() {
    let body = fn_body(SUPERVISOR_MAIN, "fn respawn_decision(");
    assert!(
        body.contains("EXIT_CODE_RESPAWN"),
        "respawn_decision must use EXIT_CODE_RESPAWN, not a bare 100"
    );
}

/// vauban-web and the SQL proxy share a pipe: when one is restarted the
/// other is too, so that neither keeps the end of a pipe nobody reads.
#[test]
fn web_linked_group_contains_proxy_db() {
    let prod = prod_source();
    assert!(
        prod.contains("&[\"web\", \"proxy_db\"]"),
        "LINKED_RESTART_GROUPS must pair web with proxy_db"
    );
}

/// A disabled SQL proxy is never started: not at boot, and not by a
/// restart of the group it belongs to.
///
/// At boot the spawn loop leaves it out before it creates anything
/// for it, so it never enters the table of children. Both restart
/// paths walk that table and nothing else: a service that is not in it
/// is not restarted, and no restart is scheduled for it.
#[test]
fn disabled_sql_proxy_is_never_started_nor_restarted() {
    let run = fn_body(SUPERVISOR_MAIN, "fn run_supervisor(");
    let skip = run
        .find("if service_key == \"proxy_db\" && !config.ssh.database.enabled {")
        .expect("the spawn loop must skip a disabled proxy_db");
    let after_skip = &run[skip..];
    assert!(
        after_skip[..after_skip.find('}').expect("block end")].contains("continue;"),
        "the skip must leave the iteration"
    );
    let insert = run
        .find("children.insert(")
        .expect("the spawn loop registers the children it starts");
    assert!(
        skip < insert,
        "the skip must come before the child is registered"
    );
    // The listener and its key are prepared under the same switch.
    let prepare = run
        .find("prepare_db_listener(&config.ssh.database)")
        .expect("listener preparation");
    let guard = run[..prepare]
        .rfind("if config.ssh.database.enabled {")
        .expect("the preparation is under the switch");
    assert!(
        prepare - guard < 200,
        "the preparation sits right under the switch"
    );

    let linked = fn_body(SUPERVISOR_MAIN, "fn respawn_linked_group(");
    let step = linked
        .find("// Step 6: Respawn each service in the group")
        .expect("respawn step");
    let respawn = &linked[step..];
    assert!(
        respawn.contains("for &service_key in group {\n        if let Some(state) = children.get_mut(service_key) {"),
        "a linked restart respawns only the children that exist"
    );
    assert!(
        !respawn.contains("children.insert("),
        "a linked restart never adds a child that was not started at boot"
    );
}

#[test]
fn web_linked_group_contains_proxy_mcp() {
    let prod = prod_source();
    assert!(
        prod.contains("&[\"web\", \"proxy_mcp\"]"),
        "LINKED_RESTART_GROUPS must pair web with proxy_mcp"
    );
}

/// A linked restart re-pushes the identity loaded from disk; it never
/// mints a new key while the files are present and valid, so the SPKI
/// the shim pinned survives any number of restarts. The 20-restart
/// runtime battle is `battle_twenty_linked_restarts_keep_one_spki`.
#[test]
fn linked_restart_reuses_the_tunnel_identity_on_disk() {
    let linked = fn_body(SUPERVISOR_MAIN, "fn respawn_linked_group(");
    assert!(linked.contains("send_mcp_tunnel_identity(proxy, web, &config.server.tls.cert_path)"));
    let ensure = fn_body(SUPERVISOR_MAIN, "fn ensure_mcp_tunnel_identity(");
    assert!(
        ensure.contains("if missing || expired {"),
        "a new key is generated only when the files are missing or expiring"
    );
    assert!(
        ensure.contains("KeyPair::from_pem(&pem)"),
        "a re-issue keeps the existing key, hence the SPKI"
    );
    assert!(SUPERVISOR_MAIN.contains("fn battle_twenty_linked_restarts_keep_one_spki"));
}

#[test]
fn watchdog_uses_linked_group_keys() {
    let body = fn_body(SUPERVISOR_MAIN, "fn watchdog_loop(");
    assert!(
        body.contains("linked_group_keys("),
        "watchdog_loop must resolve the transitive closure"
    );
    assert!(
        body.contains("pipe_store: &mut PipeStore"),
        "watchdog_loop must take &mut PipeStore"
    );
}

/// One place alone reads the exit of any child, and gives it to the restart
/// policy. Elsewhere, a `waitpid(-1)` would lose the exit of a service
/// nobody then restarts.
#[test]
fn only_the_reaper_waits_for_any_child() {
    let prod = prod_source();
    assert_eq!(prod.matches("waitpid(Pid::from_raw(-1)").count(), 1);
    let reaper = fn_body(SUPERVISOR_MAIN, "fn reap_children(");
    assert!(reaper.contains("waitpid(Pid::from_raw(-1)"));
    let linked = fn_body(SUPERVISOR_MAIN, "fn respawn_linked_group(");
    assert!(linked.contains("mcp_watchdog::reap(service_key, pid)"));
}

/// Nobody signals a service without looking at its pid first.
#[test]
fn a_service_is_signalled_only_when_it_runs() {
    for name in ["fn kill_and_respawn(", "fn drain_and_restart("] {
        let body = fn_body(SUPERVISOR_MAIN, name);
        let guard = body
            .find("mcp_watchdog::is_stopped(state)")
            .unwrap_or_else(|| panic!("{name} must refuse a stopped service"));
        for act in ["kill(pid", "state.channel.send("] {
            assert!(body.find(act).is_none_or(|at| guard < at), "{name} {act}");
        }
    }
}
