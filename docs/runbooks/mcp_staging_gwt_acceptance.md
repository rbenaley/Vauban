# Runbook -- MCP staging acceptance

> Manual validation after shipping the MCP leaf (crates **0.9.44**,
> hop 2 moved onto the bastion HTTPS listener in **0.9.45**).
> Hop 1 is `POST /api/v1/mcp/sessions` with a `vbn_` key. Hop 2 is
> `POST /mcp` on that same HTTPS origin with the returned `vbw_` bearer.
> The proxy has no listener, no `/health` and no `/session` control plane.
> The 0.9.45 transport checks are in
> [mcp_hop2_relay_smoke_test.md](mcp_hop2_relay_smoke_test.md)
> (section D covers leaf shutdown).
>
> Audience: release / staging operators.
> Severity: **BLOCKING** for **0.9.44**.

Related:

- [Privsep 1.3](../technical/Vauban_Privsep_Architecture_EN(1.3).md)
- Lint: `vauban-proxy-mcp/scripts/check_mcp_no_lab_escape.sh`
- Packaging: `pkg/check-mcp-pkg.sh`

## Automated prerequisites

```bash
bash vauban-proxy-mcp/scripts/check_mcp_no_lab_escape.sh
bash pkg/check-mcp-pkg.sh
rtk cargo test -p vauban-proxy-mcp -p vauban-supervisor -p vauban-web -- mcp -- --test-threads=1
```

`[mcp].enabled` stays false in `config/default.toml` and
`config/vauban.conf` until this runbook is executed on a staging host
that has set `enabled = true` in an overlay. `allow_loopback_targets`
stays false.

## A -- open and relay

1. Create an MCP asset and an access rule whose tool allow-list is non-empty.
2. `POST /api/v1/mcp/sessions` with a `vbn_` key, the asset id, and a justification of 10 to 1000 characters.
3. Pass: the JSON contains `session_id`, `url`, and a `bearer` that starts with `vbw_`. `POST /api/v1/sessions` with the same asset does not return a `vbw_`.
4. `POST /mcp` on the proxy with `Authorization: Bearer <vbw_>` and a JSON-RPC `initialize`. Pass: the proxy answers, and a call outside the frozen allow-list is refused before the upstream (`-32001` or `-32033`).
5. `POST /health` and `POST /session` on the proxy are 404.

## B -- HITL by a second human

1. Put one tool in HITL on the access rule and repeat A.
2. `tools/call` on that tool returns `-32030`.
3. A second human who is not the opener approves it on `/sessions/mcp`.
4. Pass: the same `tools/call` is then relayed. The opener cannot approve their own pending.

## C -- linked restart, no reqwest

1. Kill `vauban-proxy-mcp`.
2. Pass: the supervisor restarts the linked group `{web, proxy_ssh, proxy_rdp, proxy_mcp}` and the pipes come back.
3. `vauban-proxy-mcp` does not link `reqwest`. `bash vauban-proxy-mcp/scripts/check_mcp_no_lab_escape.sh` is clean.
4. A `TcpConnect` aimed at the proxy's own listen port is refused.

## D -- taking access away ends open visits

Setup: two MCP assets, `ops` with tools `list_tasks` and `delete_task`,
and `other` with `list_tasks`. User U1 is in a group whose rule allows
both tools on `ops`. User U2 is in another group whose rule allows only
`list_tasks` on `ops` (`delete_task` Off). U3 has a visit on `other`.
Each user opens a visit (A, steps 2 to 4) and calls `list_tasks` once.

1. Access-rule change: edit U1's rule (any field) and save.
   Pass: within a second U1's next call gets `-32004`,
   `data.reason` `access_rule_changed`, message
   `Session closed because the access rule "<rule>" was changed. Open a new session to continue.`
   U2's and U3's visits still answer.
2. Disapprove: U1 opens a new visit. On `ops`, in the tool catalogue,
   click **Disapprove** on `delete_task`.
   Pass: the flash reads `MCP tool disapproved. 1 open session(s) that used it were closed.`;
   within a second U1's next call gets `-32004`, `data.reason`
   `tool_disapproved`, message
   `Session closed because the tool "delete_task" was disapproved on "ops". Open a new session to continue.`;
   U1 sees the same sentence in the sidebar; `/sessions/mcp` shows the
   visit terminated with a `D-` decision U1 can contest from My Requests.
3. Pass: U2's visit (rule had `delete_task` Off) and U3's visit (other
   asset) still answer; neither user gets a notice.
4. U1 opens a new visit. Pass: `tools/list` has no `delete_task`; a
   `tools/call` on it gets `-32001` `tool_not_allowed` with
   `data.status` `disapproved`, and the upstream log shows no call.
   U1's rule shows no `delete_task` mode.
5. Next to **Discover tools**, **Approve all (N)** counts `delete_task`.
   Click it. Pass: `delete_task` is `approved` again and Off in U1's
   rule until an administrator sets it.
6. A forwarding asset and a user whose directory name has an accent
   (`josé`): the visit opens and the upstream log shows
   `X-Vauban-User-Name: jos%C3%A9`.
