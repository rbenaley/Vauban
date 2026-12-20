# Runbook -- signed session tokens smoke test

> Manual validation after shipping **signed session tokens** (crates
> **0.9.65**): the supervisor draws a hybrid key pair at start,
> `vauban-access` signs, the supervisor and the four protocol proxies
> verify with a key that signs nothing, and the broker serves each
> target to its own callers. CI covers the format, the forgeries and
> the caller table; staging proves the real processes, the
> environment of each child, and the restart paths.
>
> Audience: release / staging operators.
> Severity: **BLOCKING** for **0.9.65** (coordinated supervisor,
> access, the four proxies, web and shared). Do not ship without A-F.

Related:

- [AccessGuard Architecture 1.1](../technical/Vauban_AccessGuard_Architecture_EN(1.1).md) §6
- [Privilege Separation Architecture 1.5](../technical/Vauban_Privsep_Architecture_EN(1.5).md)
- [ADR 013](../adr/013-signed-session-tokens.md)
- [Linked restart smoke test](linked_restart_smoke_test.md)

## Automated prerequisites

The database-backed suites share one test database: run them in
series, and never two runs at once.

```bash
rtk cargo fmt --all -- --check
rtk cargo clippy --workspace --all-targets --all-features -- -D warnings
rtk cargo test -p shared --all-features -- hybrid_sig session_token
rtk cargo test -p shared --all-features --test hybrid_sig_proptest --test session_token_proptest --test mcp_replay_battle_test
rtk cargo test -p vauban-supervisor --all-features -- session_token attack_ --test-threads=1
rtk cargo test -p vauban-supervisor --all-features --test session_token_keys_pin_test
rtk cargo test -p vauban-access --all-features -- --test-threads=1
```

## A -- every binary is 0.9.65

A 0.9.64 proxy under a 0.9.65 supervisor does not start: it looks for
a variable that no longer exists.

1. Upgrade the package. All services restart together.
2. Pass: every service is up, and the supervisor log has one line
   `Generated session-token key pair (Ed25519 + ML-DSA-65)`.
3. Pass: each of `vauban-proxy-ssh`, `vauban-proxy-rdp`,
   `vauban-proxy-iacs` and `vauban-proxy-mcp` (when enabled) logs
   `session-token verifying key loaded`, and `vauban-access` logs
   `Loaded session-token issuer key from environment`.
   `vauban-proxy-db` (when enabled) receives the same verifying key
   and logs no line for it: its proof is a SQL connection that opens
   ([SQL access smoke test](db_mandate_smoke_test.md), section B).
4. Pass: no log line of any service names `VAUBAN_SESSION_TOKEN_KEY`.

## B -- who holds what

The keys are in memory only. Each child removes its variable when it
has read it.

1. For each running service, read its environment as root
   (`procstat -e <pid>` on FreeBSD).
2. Pass: no service shows `VAUBAN_SESSION_TOKEN_ISSUER_KEY` or
   `VAUBAN_SESSION_TOKEN_VERIFYING_KEY`. Both were removed after
   reading.
3. Pass: nothing under the data and configuration directories of the
   bastion contains a session-token key (there is no file to find:
   search for the two variable names, expect no hit outside the
   documentation).

## C -- each protocol opens a session

1. Open an SSH terminal, an RDP session, an SFTP connection with a
   native client, an IACS tunnel and an MCP visit, each on its own
   asset.
2. Pass: all five open. On the IACS tunnel, open two channels one
   after the other; on the MCP visit, call a tool twice. Both reuse
   the token of the session and both succeed.
3. Pass: the supervisor log has no `session token rejected` and no
   `caller not allowed for this target`.

## D -- restart of `vauban-access` alone

1. With an IACS tunnel or an MCP visit open, kill `vauban-access`.
2. Pass: the supervisor restarts it, and it logs the issuer key
   loaded. The proxies do not restart.
3. Open a new SSH session.
4. Pass: it opens. The proxies that stayed up accept a token signed
   by the restarted `vauban-access`: the pair lives in the supervisor
   and was given again.

## E -- restart of the bastion

1. Restart the supervisor.
2. Pass: a new pair is drawn (one `Generated session-token key pair`
   line), every child starts, and a new session of each protocol
   opens.

## F -- cost on this host

The figures in the architecture document come from a developer
workstation.

1. Open twenty SSH sessions in a row from a script that follows the
   web flow, and read the time between the `IssueSessionToken` request
   and the proxy's session-open line for each.
2. Pass: the signature and the two verifications are not visible next
   to the database round trip and the SSH handshake (well under a
   millisecond in total). Record the median in the release notes.

## What this runbook does not cover

- A compromised supervisor. It holds the issuer key and opens the
  sockets itself: it is the trust base.
- What a compromised proxy sees of its own sessions.
