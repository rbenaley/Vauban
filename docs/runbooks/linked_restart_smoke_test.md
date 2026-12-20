# Runbook -- Linked restart pipe ownership smoke test

> Manual validation after shipping **PipeStore + transitive linked
> restart** (crates **0.9.43+**). A first-match linked group plus a
> dropped local pipe map left stale fd numbers in `service_pipes`; the
> second restart of `web` then broke SSH and RDP together. CI covers
> store / closure / EOF / pump layers; staging proves two successive
> kills leave sessions and host-key / cert checks working.
>
> Audience: release / staging operators.
> Severity: **BLOCKING** for production supervisor respawn.

Related:

- [Privsep Architecture 1.5](../technical/Vauban_Privsep_Architecture_EN(1.5).md) §7.5
- [IPC topology debugging](ipc_topology_debugging.md)
- [SQL access smoke test](db_mandate_smoke_test.md), section F, for
  the same restarts under SQL traffic
- Lint: `shared/scripts/check_ipc_eof_handling.sh`

## Automated prerequisites

```bash
bash shared/scripts/check_ipc_eof_handling.sh
rtk cargo fmt --all -- --check
rtk cargo clippy -p shared -p vauban-supervisor -p vauban-web -p vauban-proxy-ssh --all-targets -- -D warnings
rtk cargo clippy -p vauban-proxy-rdp --all-targets -- -D warnings
rtk cargo test -p shared -p vauban-supervisor -p vauban-web -p vauban-proxy-ssh -- pipe_store linked pump_exit web_eof recv_after_eof classify_web -- --test-threads=1
rtk cargo test -p vauban-proxy-rdp -- classify_web recv_delivers battle_recv e2e_select -- --test-threads=1
```

## Lab prerequisites

- Packaged binaries **0.9.43+** with production `vauban.conf`.
- One SSH asset and one RDP asset the operator can open.
- Ability to `kill -9` / `kill -STOP` children and read `/var/log/vauban.log`.
- `fstat -p <supervisor-pid>` (or `procstat -f`) for fd-count stability.

## The linked closure

`vauban-web` shares pipes with every proxy it drives, so the group
is transitive: `web`, `proxy_ssh`, `proxy_rdp`, `proxy_mcp` and
`proxy_db`. A death of any of them restarts all of them. Only the
services that are started are killed and respawned: with
`[mcp]` or `[ssh.database]` disabled, that proxy is absent from
what actually restarts. The steps below name `proxy_ssh` and
`proxy_rdp`, which always run; with the optional proxies enabled,
expect them in the same restart and check them the same way.

## A -- Kill web once

1. Confirm SSH and RDP sessions open; asset host-key and RDP cert
   checks succeed.
2. `kill -9` the `vauban-web` pid.
3. Expect supervisor log `Restarting linked group` listing `web`,
   `proxy_ssh`, and `proxy_rdp` (not SSH alone), with the optional
   proxies of the closure when they are started.
4. After the group is back, open SSH and RDP again; host-key / cert
   checks still succeed.

Pass: full closure restarted; both protocols work.

## B -- Kill web a second time (the production incident)

1. Wait ~1 minute after A.
2. `kill -9` `vauban-web` again.
3. Expect the same linked closure, **no** burst of
   `Web connection closed`, at most one
   `Web IPC pipe closed, exiting for linked respawn` per proxy.
4. `fstat -p <supervisor-pid>` fd count is stable versus the count
   after A (no leak, no recycled collision).
5. SSH + RDP + host-key + cert checks succeed.

Pass: second restart does not poison topology fds.

## C -- Unresponsive web after proxy_rdp kill

1. `kill -9` `vauban-proxy-rdp`; wait for the linked group to return.
2. `kill -STOP` `vauban-web` for 20 s (3 missed heartbeats at 5 s).
3. Expect `is unresponsive` then the same closure as in A restarted
   (not SSH-only).
4. `kill -CONT` is unnecessary after SIGKILL/respawn; confirm SSH and
   RDP open.

Pass: unresponsive path uses the same transitive closure.

## D -- Kill the SQL proxy (0.9.65+, `[ssh.database]` enabled)

1. Open an SSH session, an RDP session and a SQL tunnel with one
   console.
2. `kill -9` `vauban-proxy-db`.
3. Expect the same linked closure as in A: `vauban-web` and the
   other proxies restart with it. The SSH and RDP sessions are
   interrupted; this coupling is a stated limit of 0.9.65
   ([SQL Access Architecture](../technical/Vauban_DB_Architecture_EN(1.0).md),
   section 14.4).
4. After the group is back: the SQL session of step 1 is closed in
   the session list and its journal is listed as incomplete; SSH,
   RDP and a new SQL tunnel open.
5. Repeat once. `fstat -p <supervisor-pid>` fd count is stable.

Pass: two successive kills of the SQL proxy leave every protocol
working, and no journal is presented as complete when it is not.

## Rollback notes

Revert to 0.9.42 only if 0.9.43 cannot boot; 0.9.42 still has the
stale-fd class of bug. Prefer staying on 0.9.43 and collecting
`linked` / `unresponsive` / `pipe closed` log lines.
