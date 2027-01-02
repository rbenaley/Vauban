# User guide — MCP in Vauban

> For administrators and operators who use the UI.  
> Date: 2026-12-31 (crates 1.0.0-rc.1)

---

## What it is

Vauban protects **MCP tool servers** the same way it already protects SSH, RDP, and industrial assets: **who**, **which tools**, **how long**, **what is recorded**.

The agent (or a human via Connect) never talks to the tool server directly.

```mermaid
flowchart LR
  Agent[Agent or operator] --> Vauban
  Vauban --> Server[MCP server]
```

Without Vauban, the agent calls the server directly — no PAM control.

---

## Words you will see

| Term | Meaning |
|------|---------|
| **MCP asset** | The tool-server record (host, port, secret) |
| **Access rule** | Who may use which asset, with which tools |
| **API key `vbn_…`** | Machine identity. Used only to **open** a session |
| **Ticket `vbw_…`** | Short-lived bearer for the **proxy** during the visit. A random value of 47 characters; it holds no information |
| **Catalogue / TOFU** | Discover tools → they stay *pending* until an admin approves them |
| **HITL** | One tool call waits for a human Approve / Deny |
| **Mission Seal / mandate** | The agent declares a plan; after Approve, Vauban refuses any drift |
| **Recording** | Replayable session trace (same player family as SSH) |

---

## Two hops (always)

```mermaid
sequenceDiagram
  participant Agent
  participant Web as vauban-web :8443
  participant Proxy as proxy-mcp
  participant Up as MCP server

  Agent->>Web: hop 1 — POST /api/v1/mcp/sessions (Bearer vbn_)
  Web-->>Agent: session_id + url + ticket vbw_
  Agent->>Web: hop 2 — POST /mcp (Bearer vbw_), same name and port
  Web->>Proxy: relayed unchanged (direct) or as ciphertext (tunnel)
  Proxy->>Up: relay only if allowed
  Up-->>Proxy: result
  Proxy-->>Agent: result
```

- `vbn_` never talks to the proxy.
- `vbw_` is accepted on `/mcp` only; it cannot open a hop 1.
- The page that shows the `vbw_` ticket after Connect, and the hop 1 answer that carries it, are sent with `Cache-Control: no-store`: no browser or proxy keeps a copy.
- A fake key or fake ticket is refused. Nothing opens upstream.
- The visit (`vbw_`) is not one network connection. If the MCP server closes the connection (long HITL wait, MCP server restart), Vauban opens a **new connection** for the same ticket and retries **once**. If the server restarted and lost its MCP session, Vauban repeats the agent's `initialize` to it first; the agent notices nothing. That is not a new Connect. A server that closes its connection after every answer works too, up to 50 new connections a minute per session; past that the call is not sent and the agent reads `retry in a minute`. You only need a new hop 1 if the session itself is dead (`-32003` / `-32004`) or recording cannot be written.

UI Connect is the same hop 1, with a cookie instead of `vbn_`.

---

## Administrator path

```mermaid
flowchart TD
  A[1. Create MCP asset] --> B[2. Discover tools]
  B --> C[3. Approve catalogue]
  C --> D[4. Access rule — Allow / HITL / Require plan]
  D --> E[5. Role can connect MCP]
```

### 1. Create the asset

**Assets** → type **MCP** → **Hostname**, **Port**, **Upstream secret** (optional), and **Upstream TLS → Server SPKI pin**.

**Hostname** takes the host alone: a DNS name, an IPv4 or an IPv6 address, without `https://`, without a port and without a path (`127.0.0.1`, not `https://127.0.0.1:4143/mcp`). The port goes in **Port**. There is no path field: Vauban always calls `https://<hostname>:<port>/mcp`, so the MCP server must answer on `/mcp`. A value with `https://` is refused with *Hostname must be 1-255 characters: letters, digits, dots, colons, hyphens and underscores (no spaces)*.

An MCP asset has no **Account Name**: Vauban never signs in to an MCP server with an account.

**Upstream secret.** Many MCP servers (a CRM, for example) refuse any call without a shared secret, so that they can only be reached through Vauban. Type that secret in the **Upstream secret** card. Vauban sends it to the MCP server as `Authorization: Bearer <secret>` on every call, tool discovery included. It is stored encrypted for this asset and never shown again: the edit page only says whether one is stored. On the edit page, leave the field blank to keep the current secret, type a new value to replace it, or tick **Remove upstream secret** to remove it (not both). The secret cannot contain a line break, and it cannot be saved while the vault is down. Visits already open keep the secret they started with; the change applies to the next visit and the next discovery. The generic **Secret** field of SSH and RDP assets is not used for MCP.

If you change the **hostname** or the **port** of an asset, its stored secret stays: you do not type it again. What protects it is the **certificate pin**, which stays too. Vauban checks it before it sends anything, so a server that does not present the pinned certificate receives nothing: the visit is refused and the asset page says so. To accept another certificate, type its pin in the form; the change is in the audit log.

Vauban always talks to the MCP server in HTTPS, even on `127.0.0.1`, and checks the server key against the pin (`SHA256:<base64>` of the SubjectPublicKeyInfo). Without a pin, discover and sessions are refused.

The upstream secret (and the identity signing key, below) is encrypted together with the name of **this asset** and what it is for: the MCP proxy uses it for this asset and nothing else, and it refuses an SSH or RDP password put in its place. A secret saved by an older version, or copied from another asset, is refused at Connect with *Credential refused: the secret is not sealed for this MCP asset (saved before the upgrade, or taken from another asset): run `vauban-supervisor migrate-asset-secrets`, or enter the secret again* (for the signing key the sentence starts with *Identity cannot be signed:*). The refusal is written to the audit log. The two secrets of an asset are not interchangeable either: *the secret is this asset's other secret (upstream secret and identity key swapped, refused)*. A secret the vault cannot open refuses the visit too, before the MCP server is reached, with *Credential refused: the vault cannot open the secret (forged, damaged, or saved before the upgrade; refused): run `vauban-supervisor migrate-asset-secrets`, or enter the secret again*; it is written to the audit log as a privilege escalation attempt. If the vault answers with another error, the visit is refused with *Credential decrypt failed: vault decrypt error: …*; if the vault does not answer (stopped, or no answer within 10 seconds), the visit is refused promptly with *Credential decrypt failed: the vault is unavailable, try again: …*. Both are written to the audit log as an access denied (`mcp_secret_unopened`), not as an attack; after an outage, Connect again once the vault is back. After an upgrade, the operator runs `vauban-supervisor migrate-asset-secrets` once. It refuses a secret, on its own line, and leaves it as it is, when the secret is not a string (*not a string: enter this secret again*), when an MCP asset holds another secret field such as an SSH key (*not a secret of an MCP asset: remove it from the asset*), and when an identity key is not a 32-byte Ed25519 seed (*not a 32-byte Ed25519 seed in standard base64: enter this secret again*). It exits non-zero while any secret is left, or when an asset changed while it ran: run it again. An upstream secret copied from another asset must be entered again on the edit page. An identity signing key cannot be typed there: when one is refused, the operator removes the pair from the asset's record, the next visit makes a new one, and the MCP server must be given the new public key. A secret encrypted without the name of its asset, found on no other asset, is not taken unless the operator names the asset: the step prints *a ciphertext without a label, maybe another asset's secret: check the upstream, then run again with --accept-shared <asset uuid>, or enter this secret again* with the upstream URL; after checking that upstream, run `vauban-supervisor migrate-asset-secrets --accept-shared <asset uuid>` (one flag per asset), or enter the secret again. A UUID that names no asset is refused (*no asset has this UUID: nothing is accepted for it*) and the run fails.

**Forward identity** (off by default) tells the MCP server who is behind each visit. When it is on, every request Vauban sends for a visit carries three headers beside the upstream secret:

| Header | Value |
|---|---|
| `X-Vauban-User-Id` | UUID of the Vauban user who opened the visit (the agent's account). Stable. |
| `X-Vauban-User-Name` | That user's Vauban username, percent-encoded as UTF-8 (RFC 3986): plain ASCII names are sent as they are, `josé` is sent `jos%C3%A9`. Decode it on the server. |
| `X-Vauban-Session-Id` | UUID of the visit, the one shown in `/sessions/mcp`. Never the `vbw_…` ticket. |

The tool name is in the request body, so the server can log which agent called which tool. Vauban never relays a header sent by the agent, so an agent cannot name itself. A tool discovery sends them too: they name the administrator who asked for it.

Each request also carries **`X-Vauban-Identity`**, a signed token (JWT, valid 60 seconds) with the same user, name and visit, and the asset UUID as audience. Each asset has its own key, made when the asset is saved with Forward identity on and the vault running (the private key is always stored encrypted; without a vault no key is made and visits to that asset are refused until it is saved again with the vault up): the edit page then shows its **Identity public key** and its fingerprint. Give that key to the server owner; the server verifies the token before trusting who calls. **Never base an authorization decision on the three plain headers**: use the signed token. An asset that forwarded identity before this version gets its key at its next visit (if the vault is running); its new public key then shows on the edit page.

What the server owner needs to know:

- The token is signed with two algorithms at once, ML-DSA-65 and Ed25519 (RFC 10073), so that a future quantum computer able to break Ed25519 does not let anyone speak for your users. **Both signatures must be checked.**
- Usual JWT libraries refuse the token, because its `alg` (`VAUBAN-ML-DSA-65-Ed25519`) is not a registered name. Copy `tools/mcp-lab/vauban_identity.py` (Python, `cryptography` 47 or later), or follow the recipe in the architecture document, "Signed identity".
- The header is about 5 kB. If the server, or a reverse proxy in front of it, answers 431 or 400 once Forward identity is on, raise its limit on request headers (16 kB is comfortable).
- A key made by an earlier build used Ed25519 alone. It is replaced at the next save or visit of the asset, and visits are refused until then if the vault is not running. The server refuses every call until it is given the new public key: plan the two together. The audit log line (`mcp_identity_key_sealed` or `mcp_forward_identity`) has `former_key_replaced` and the fingerprint of the new key.
- Before you give a key to a server, compare the fingerprint of the edit page with the audit log line that made it (`key_minted` true, or `mcp_identity_key_sealed`). If no line has it, the key was not made by Vauban: do not use it.
- If a visit or **Discover tools** is refused with *Identity cannot be signed: the public key shown for this asset is not the one of its signing key*, somebody changed the key in the database. Do not give it to the server, and call whoever runs the appliance: the refusal is in the audit log.

On a packaged FreeBSD install, MCP is **off by default**. Set `[mcp].enabled = true` and restart, or the proxy does not start.

### 2–3. Discover and approve tools

Asset page → **Edit** → **Discovered tools** panel. Run **Discover tools**. New or changed tools appear as **pending**. Approve the ones you accept. An unapproved tool can never be called, whatever the access rules say.

| Button | Where | What it does |
|---|---|---|
| **Approve all (N)** | next to **Discover tools**, shown when something can be approved | Approves every pending and every disapproved tool, the extras waiting on approved tools, and the server instructions if they wait too. Approved tools start **Off** in the access rules. |
| **Approve** | row of a pending or disapproved tool, or of an approved tool with **extras not approved** | Approves that tool, as the page showed it. |
| **Disapprove** | row of an approved or pending tool | Refuses that tool. |

A **disapproved** tool:

- leaves the access rules at once: its mode (Allow, HITL, Require plan) is erased;
- ends, at once, every open agent visit that was granted it, like a change to its access rule. The agent receives *Session closed because the tool "…" was disapproved on "…". Open a new session to continue.* and the visit owner sees the same sentence in the sidebar. The visit gets a contestable decision `D-…`. A new visit is opened without the tool;
- leaves running the visits that never had it (their rule left it Off). The message after **Disapprove** says how many visits were closed;
- a call already running when you click finishes; nothing more goes through that visit, not even a call a human had approved (HITL) or a step of a sealed mission;
- stays disapproved after a new **Discover tools**, even if the server drops it and offers it again;
- shows **no longer served**, with no Approve button, while the last discovery did not see it: it cannot be approved until a discovery sees it again;
- comes back through **Approve** on its row or **Approve all**, and then starts **Off** in the access rules, like any newly approved tool.

**Approve all** approves what the page showed. If another administrator refuses or changes a tool before you click, nothing is approved and you are asked to review the page again.

**Discover tools**, **Approve**, **Approve all** and **Disapprove** are recorded in the audit log before they are saved; **Approve all** records the names it approves (the first 100) and how many. If the audit log does not confirm the action, nothing is saved and you read "Nothing was saved: the audit log did not confirm this action. Try again." If another administrator changed the asset at the same moment, or the database failed, nothing is saved and you see an error: try again (the audit log then says the action was not applied). Turning **Forward identity** on or off is recorded the same way, before the asset is saved.

A tool name may only use letters, digits and `_ . - /`, up to 128 characters. A tool whose name breaks this rule (a space, an accent, a look-alike letter from another alphabet, two names that differ only by case such as `Read_File` and `read_file`) does not stop the other tools: it appears with a red **not approvable** badge and the reason, and can never be approved. Ask the server owner to rename it.

Some MCP servers answer in an event stream (SSE) that they keep open for later notifications. Vauban reads the answer, drops that connection and opens a new one to the same server for the next request, once per request, with the same diagnostic token and the same pin check. Discover works against such a server; you have nothing to configure.

Each pending tool says why, next to the badge:

- *New on the upstream server since …* — first time Vauban sees it.
- *Definition changed on the upstream server on … (description, input schema). Review the change before approving again.* — it was approved, then the MCP server changed it. **View change** shows the approved and the current description side by side, and whether the input schema changed. A changed description can hide instructions aimed at the AI agent (rug pull): read it before approving.

Vauban also catches the change live. Agents never read the MCP server's list of tools: Vauban answers them itself with the cards you approved. It compares the server's list with the approved cards when a visit starts, then every 5 minutes while a visit is open on that server, and sooner when the server gives a sign that something changed (it announces a new list, its name, version or instructions changed, or it refuses a call that matched the approved card); at most once a minute per server. A server that changes a tool without saying so is caught all the same. If an approved tool changed, or the server no longer lists it, that tool is **quarantined**: it disappears for the agents of every open visit and of every visit opened later, until you approve it again, even if the server changes it back; its calls are refused (`-32002`), it goes back to pending here with the before and after, its modes are erased from the access rules, and approvers get a `mcp.tool_definition_drift` mail: one mail per server per hour at most, listing every changed tool (the session owner gets a sidebar notice). **Approve** pins the new definition; sessions opened after that can use it again. A server that sends change signals in bursts is recorded as noisy in the audit, once an hour.

If Vauban cannot compare at all (the list is too large, never ends, or the server keeps failing), it does not guess: the server is **unverifiable** and every approved tool of it is refused, in open visits and in visits opened later, until a comparison succeeds (calls get `-32002`), a critical `mcp_server_unverifiable` event is written and approvers are mailed (at most once an hour). This check protects you from an honest server that changes; against a hostile server, the modes (HITL, Require plan) and the missions are what protect you.

The panel also shows the MCP server's own **instructions** (the text it sends at `initialize`). They reach the agent only once approved, after the Vauban rules, in a block marked as untrusted. If the server changes them, agents keep reading the approved version while the change goes back to pending with the same **View change**.

Agents see exactly what you approved about a tool: its name, description and arguments, and, once approved, its title, its labels (annotations such as "read only") and its result format. **Full definition** on the row shows the whole card before you approve. Other fields a server adds never reach the agent. A tool approved before Vauban showed these extras keeps working without them and shows **extras not approved** with an **Approve** button; **Approve all** counts them.

These tools can never be approved:

- a tool whose name breaks the naming rule above (**not approvable**);
- **schema unverifiable**: Vauban checks every rule of a tool's input schema (JSON Schema 2020-12 and draft-07) or refuses the tool; a schema using a rule Vauban does not check (`$dynamicRef`, `unevaluatedProperties`, a reference to another address, a `pattern` with syntax whose meaning Vauban cannot be sure of, such as `- next to \w inside a character class`…) is shown with the reason. If such a tool was already approved, its calls are refused (`-32602` `unsupported_schema`). After an upgrade, Vauban judges every kept schema again with its current rules, so a tool that was approved before may show **schema unverifiable**: check your MCP asset pages after each upgrade.
- a tool whose definition is larger than 16 KiB.

A tool whose schema uses `format` (for example `"format": "email"`) shows **format is not enforced by Vauban**: JSON Schema makes `format` a note, not a rule, so a value in another format is not refused. If the format matters, ask the server owner to use `pattern` instead, or set the tool to HITL.

An asset approved by an old version keeps only a list of tool names, not the approved cards. Its granted tools are refused (`-32001`, `data.status` `not_approved`: *This tool has no approved definition: an administrator must approve it before it can be used.*) until you approve each of them again on the asset page.

### 4. Grant access

Sidebar **MCP** → **Access Rules** (`/sessions/mcp/access`).

Link a user group to an asset group. **One mode per tool name** (a single select — not three independent flags). The matrix is grouped by MCP asset; a name that several assets expose is one row (one mode for the group):

| Mode | Effect |
|------|--------|
| **Off** | This rule does not grant that tool |
| **Allow** | The tool may run with no extra gate |
| **HITL** | Granted + first call waits on `/sessions/mcp` |
| **Require plan** | Granted + Mission Seal (Story + Contract, then anti-drift). Implies HITL. |

A tool is callable only if **every** applicable rule grants it **and** the asset catalogue approves it. All Off = this rule grants no tool (stored as an empty list). A rule that names no tool at all (NULL, e.g. an older row) also grants nothing, so it denies every tool for the users it covers. No approved catalogue = no tool. Setting a tool to HITL or Require plan grants it too: the human check comes on top of the grant, it does not replace it.

Vauban computes this list in one place, the access service, at the moment a visit opens. **Connect** and the agent's hop 1 both ask it, so if the list is empty they refuse at once with a clear message instead of opening a visit that can do nothing.

Discover / **Approve** on an asset only adds the name to the matrix as **Off**. It does not set Allow, HITL, or Require plan. Edit and detail show the same modes as this rule — never a dump of the SQL arrays.

A rule holds **approved tools only**. The matrix never offers a pending tool, and a save that names one is refused with *tool(s) not approved on this asset group: …*. When a tool stops being approved in the asset group, its mode is erased from the rule: the asset is deleted or edited, it leaves the group, the group is deleted, Discover or the live check sends the tool back to pending. Nothing is kept for later: a new asset with the same tool names, or the same tool approved again, starts **Off**, and you set its mode again.

**Valid from** and **Valid until** are read in your browser's time zone. A date that cannot be read, or an hour the clock change skips, refuses the form with *Valid until is not a date and time that exists in your time zone. Nothing was saved.* An empty **Valid until** is the only way to say "no end". The rule's page shows both dates.

**Approval before a visit.** Tick **Require approval before connection** under *Security Requirements* when you create or edit an MCP access rule (off by default). A visit then opens only under an approved access request of the same user, for that asset and for MCP. On `/assets` the button reads **Request** and opens the request form; an agent's hop 1 answers 403 until the request is approved. The visit then lasts at most what the approver granted and carries the justification the approver read. This is on top of HITL, which approves one call. The rule's page says *Approval required before a visit opens*, the rules list shows an **Approval** badge, and the audit names the change. An agent that runs unattended waits until a person has approved. Saving a change to a rule ends the visits open under it, so ticking the box applies to them at once.

**A visit ended while it opens.** If a supervisor or a rule change ends a visit while Vauban is still opening it, no ticket is given: *The visit was ended while it was opening* (hop 1: 409). The visit stays in the list as terminated, with who ended it.

Several rules: **Allow** is the **intersection** (empty ∩ → deny). **HITL** and **Require plan** are the **union**. SSH / RDP / IACS rules stay under **Access Rules** (`/assets/access`).

---

## Operator path (human)

1. Open the MCP asset → **Connect**.
2. Enter a **justification** (always required, 10 to 1000 characters after trim).
3. Success: the **Gateway URL** and the one-time **Bearer (vbw_)**. Failure: an error toast, as for SSH.

During the visit:

```mermaid
flowchart TD
  Call[tools/call] --> Allow{On the allow-list?}
  Allow -->|no| E32001["-32001, or -32002 pending / changed upstream"]
  Allow -->|yes| Hitl{HITL / Require plan / sealed mandate?}
  Hitl -->|yes, not yet Approved| Wait["-32030 — wait on /sessions/mcp"]
  Wait -->|retry same call| Wait
  Wait --> Dec{Approve or Deny}
  Dec -->|Deny| E32032["-32032"]
  Dec -->|Approve| Seal[Mandate sealed]
  Seal --> Live{Mission in progress?}
  Live -->|yes| CS{CheckStep}
  CS -->|drift| E32033["-32033 + IAM (rule) + D-"]
  CS -->|match| Up[Upstream]
  CS -->|TTL| E32034["-32034 — no IAM"]
  Live -->|all_steps_done| Modes[Access-rule modes again]
  Modes --> Hitl
  Hitl -->|no mandate| Up
```

- HITL Approve / Deny is **one call**. It does **not** remove anyone from a group. Retrying before Approve stays `-32030` (pending). The opener cannot Approve their own pending (SoD). The `vbn_` that opened the session cannot decide it either.
- Approve / Deny is done **only in the web UI** (`/sessions/mcp`), by a logged-in human (password + TOTP) with `sessions:supervise`. There is no API route for it: an API key, which an agent may hold, can never approve. The outcome (or the reason for a refusal) is shown on the page. The decision is recorded in the audit log before it is sent: if the audit log does not confirm it, nothing is decided, the request stays listed and you read "Nothing was saved: the audit log did not confirm this action. Try again." A decision that arrives after its session ended is not applied, and the audit log says so.
- After Approve, **every** `tools/call` is CheckStepped **while the mission is in progress**. Drift always cuts the session and mints a contestable `D-…` (`mandate_drift`). The IAM consequence is set on the MCP access rule (`Mission Seal drift`): cut visit only, suspend group (default), revoke the hop-1 API key, or soft-delete the user. Overturn restores the group only when the rule used suspend group. After every Contract step is done, tools revert to their access-rule modes (Allow runs; HITL waits; Require plan needs a new Story + Contract). The tool is not banned.
- If rights disappear mid-session, the live session is cut. The old ticket does not come back.
- If the MCP server changes an approved tool, the agent stops seeing it and gets `-32002` with: "This tool is temporarily unavailable: its definition changed on the upstream server since it was approved. An administrator must review and re-approve it." The same sentence appears in your sidebar. Ask an administrator to review it on the asset page; after Approve, open a new session.

Replay is the same player as SSH. Full audit evidence stays on the server.

---

## AI agent path

1. Authenticate with `vbn_…` (rights ≤ the human owner).
2. `POST /api/v1/mcp/sessions` with the asset id and a justification of 10 to 1000 characters.
3. Keep `url` + `vbw_…` + expiry.
   A **503** means something did not answer (the MCP server cannot be reached, or the Vauban vault): try again in a moment. If it says that the server does not present the certificate Vauban expects, trying again does not help: an administrator checks the server, then pins its new certificate on the asset. A **500** will not pass by itself: tell an administrator, who finds the reason in the Vauban log.
4. Every MCP request goes to `url` (`https://<bastion>/mcp`) with that ticket. A client that can set `Authorization: Bearer` posts there directly. A client that only speaks stdio runs the `vauban-mcp` shim, which opens the same URL through the tunnel. Hosted connectors that require MCP OAuth are not supported ([ADR 009](../adr/009-mcp-no-oauth-for-now.md)).
   If the connection drops after the shim sent a `tools/call`, it never sends it again: the agent gets `-32603` `vauban_outcome_unknown`, *It may have run. Check its effect before calling again.* The shim speaks HTTPS only and follows no redirect.

When a tool has **Require plan**, hop 2 `tools/list` adds `arguments.vauban` (Story + Contract) to that tool’s `inputSchema`. The first `tools/call` must include `arguments.vauban.story` and `arguments.vauban.contract` (that call always queues `-32030` HITL). Retrying before a human Approves stays `-32030`; upstream is not called. `_meta.vauban` is still accepted (curl). After Approve, later **Contract** steps send the tool + args only — Vauban CheckSteps. During the mission, a call that is not in the Contract (even an Allow tool) is **drift** (`-32033`), not `-32001`. After every step is done, an Allow tool is a normal call; a Require plan tool without `vauban` is `-32602` (not IAM). Story+Contract again starts a **new** mission (replace).

During a mission the agent runs **one step at a time**: a call sent while another step is still running gets `-32010` `step_inflight` and should be retried. If a step's call reached the MCP server but its result is unknown (timeout, connection lost, oversized answer), Vauban never sends that step again: the mission is **interrupted** (`data.reason` `step_outcome_unknown`, then `-32033` `mission_interrupted`). This is not a drift and triggers no sanction. To go on, the agent sends a new Story + Contract, which a human approves again.

A step the MCP server answers with a **failure** (a tool error, a JSON-RPC error or an HTTP error) unlocks nothing: if another step waits for it, the mission stops there the same way, so a deletion never follows a failed backup. The approver sees the order on each step: *after 1* or *any order*. Steps are not run in the order they are listed unless the plan says so. A plan whose order names a step it does not have is refused.

A visit runs **one mission at a time**. Approving a new plan while another mission of the visit is still in progress, or while another plan of the visit is being approved, is recorded as a denial (the audit line says why: `mission_active`), and so is an approval whose plan cannot be sealed (`seal_failed`). The agent sends the plan again once the running mission is done or expired. Refusing one waiting call never touches the mission in progress.

- **Story** (`summary`, `context`, `objective`, `risks`) is for the **human**. Vauban does not authorize from it.
- **Contract** is the only perimeter Vauban checks after Approve.

Write the Story in clear English. The HITL UI is English.

### What the agent may send

Vauban rebuilds every request it sends to the MCP server from the fields it checked. A request outside these bounds is refused, recorded, and never reaches the server:

- **The first request is `initialize`.** Every other method sent before an `initialize` the server accepted gets `-32600` `initialize_required`. `initialize` counts against the call-rate limit like a tool call.
- **`_meta`** must be an object. Vauban passes on only `progressToken` (a string of at most 128 bytes or an integer) and reads its own `_meta.vauban`. Any other key (clients add their own, such as `claudecode/toolUseId`) is accepted and left out of what the server receives. A `progressToken` of another shape, or a key that is `vauban` or `progressToken` in another spelling, gets `-32600` `unknown_key` with HTTP 400 and `data.key` naming it (`_meta.progressToken`).
- **Numbers** are relayed exactly up to 64 bits. A longer integer, or a decimal of more than 17 digits, is rounded as most JSON readers do: send it as text.
- **The `id`** is a string of at most 128 bytes or an integer. Any other `id` (`null`, a float, an object, a longer string) gets `-32600` `invalid_id` with HTTP 400 and `"id": null`. A `tools/call` or an `initialize` must carry an `id`: without one it gets `-32600` `missing_id` (HTTP 400, `"id": null`). `notifications/initialized` carries none.
- **`initialize`**: `clientInfo` is at most 1024 bytes and `capabilities` at most 4096 bytes. A larger one gets `-32600` `param_too_large` with HTTP 400 and `data.key` `params.clientInfo` or `params.capabilities`.
- **What the server receives is recorded** before it is sent: the visit's recording keeps each request's `id` and `progressToken`, and for `initialize` its client, the protocol version the server is asked for and a digest of its parameters. Every refused request is recorded too, in the visit's recording and the audit log, including a method Vauban does not relay (`-32601`, recorded as `unknown_method`).
- **A paused visit refuses every method** with `-32031`, not only `tools/call`.
- **A call held back while the rules changed.** A `tools/call` may wait its turn behind another call of the visit. When it reaches the server connection, Vauban checks it again. If a tool was taken away, quarantined or tightened meanwhile, the call gets the refusal it would get now. If the new rules still allow it, it gets `-32010` with `data.reason` `refused_while_waiting` and *The visit's rules changed while this call waited; it was not sent. Send it again.*: send it again.
- A refused tool's `data.status` tells why: `pending`, `tombstone`, `quarantined` or `unverifiable` (`-32002`), `disapproved` or `not_approved` (`-32001`), each with a sentence in `data.message`.

### Direct client

A client that can set a static header posts to the hop-1 `url` (`https://<bastion>/mcp`):

```json
{
  "mcpServers": {
    "vauban": {
      "url": "https://bastion.example/mcp",
      "headers": { "Authorization": "Bearer vbw_…" }
    }
  }
}
```

The `vbw_` value is the one-time ticket from hop 1, not the `vbn_` API key.

### Tunnel client

A client that only speaks stdio runs the shim. The API key stays in the environment or a file, never on the command line:

```text
VAUBAN_API_KEY=vbn_… vauban-mcp \
  --url https://bastion.example \
  --asset <asset-uuid> \
  --justification "read the ticket queue for the morning review" \
  --transport tunnel
```

Point the assistant at that command as a stdio MCP server. The first connection records the leaf pin and prints it (`learned MCP tunnel pin; compare it with the asset page`). Before you trust it, an administrator compares that `SHA256:…` value with **Tunnel fingerprint (SPKI)** on the asset page (`/assets/manage/<asset-uuid>`). If they differ, delete the entry from the pin store and stop: something sits between you and the bastion. A later pin change is refused, and the visit opened for it is ended. The pin changes only when the tunnel key of the bastion was lost or damaged (the supervisor's log then says *MCP tunnel key damaged*): compare the new value with the asset page before you delete the old entry.

`--url` must be `https://`. The pin is stored per origin (host and port, case-insensitive); a hop-1 answer that names another host or port is refused. A pin store from an older shim (one line per bare host) is migrated on first use: the same pin moves to `host:port` and the shim logs `migrated legacy MCP tunnel pin`; a different pin is refused and the old line is kept.

A tunnel stays open while the agent sends requests with a valid ticket. It closes after 5 minutes without one, after three requests in a row answered without a valid ticket (a wrong or expired ticket, a body that is not JSON, a request whose body does not arrive within 10 seconds), and at the latest when the visit could end. A client that stops reading its socket loses the tunnel. The shim opens a new tunnel when it needs one. A browser cannot open a tunnel (403).

One visit has at most 8 requests in flight at once, whatever its transport and however its `Authorization` header is spaced, so one agent cannot take the relay every other agent shares. A ninth request is answered at once, never queued, under its own `id`: `-32029` `rate_limited`, `data.reason` `relay_busy` and the message "Too many requests of this session are in flight; retry once one of them has been answered." When every relay slot of the bastion is taken, the answer is the same with "Vauban is relaying too many requests; retry in a moment." Retry once an earlier request is answered: `relay_busy` never counts as a refusal and never ends the visit.

A call that fails (the server is down, too slow, or answers badly) is a JSON-RPC error under the `id` of that call, over HTTP 200: only that call failed, the client keeps its session and its other calls. HTTP 401 means the ticket or the visit is over.

Vauban relays what the agent asks the server, not what the server asks the agent. A tool that asks the user a question, or asks the client's model or folders, in the middle of a call ends with `upstream_asked_client`: nobody was asked, and the call may have run in part. Give such a tool everything it needs in its arguments, or do not approve it.

`vauban-mcp` adds a sentence to the short codes Vauban answers with, because assistants show nothing else: `invalid_params: missing required argument: id`. The code itself (`error.code`, `error.data`) is unchanged for programs. An error under `-32000` comes from the MCP server, not from Vauban: its words are the server's own.

A bastion whose certificate comes from a private CA needs that CA: add `--ca-file <ca.pem>`. With Claude Code, register the shim once (the key stays in its file):

```text
claude mcp add --scope local vauban -- vauban-mcp \
  --url https://bastion.example --asset <asset-uuid> \
  --justification "read the ticket queue for the morning review" \
  --api-key-file ~/.config/vauban/claude-code.vbn --ca-file <ca.pem>
```

`claude mcp list` then shows it `Connected`. Recent clients ask for MCP `2025-06-18`; Vauban speaks `2024-11-05` and `2025-03-26` and answers with `2025-03-26`, which these clients accept. A `protocolVersion` that is not a date (`YYYY-MM-DD`) closes the visit (`-32600`, `unsupported_protocol_version`).

The shim writes only JSON-RPC messages on stdout, one per line: nothing for a notification. If the answer to a request is empty or not JSON-RPC, the client gets `-32603` (`vauban_empty_answer` or `vauban_answer_not_json`) instead of waiting; for a call sent directly it gets `vauban_outcome_unknown`, unless it was refused before it ran. A line that is not JSON gets `-32700`, one over 1 MiB or a batch of requests gets `-32600`, and the shim goes on. When no answer comes within 150 seconds (a lost network, a laptop that slept), a call gets `vauban_outcome_unknown`: it may have run, check before calling again.

**When the client stops.** The shim ends its visit, so it no longer counts among the user's open sessions. My Requests offers no **Contest** for a visit its own user ended. If the client only closes the shim's input, a call still running has 10 seconds to answer, then the visit ends. If Vauban cannot be reached at that moment, the visit ends at its time. The same holds for a client that connects directly to an asset that wants the tunnel: it is refused (`tunnel_required`), and its visit ends with it.

**When the visit cannot open.** The shim opens the visit on the client's first message, and a refusal is the answer to that message, so the client shows it: `Vauban did not open the visit (HTTP 403): …` followed by Vauban's sentence (approval required, no access rule, revoked key…). The shim keeps running: once the cause is fixed, the next request opens the visit, with nothing to restart. If Vauban cannot be reached, the request gets `Vauban was not reached, the request was not run`; send it again later.

**When the visit expires.** A visit ends at its time (1 hour by default). The shim then ends it and opens another one before the next request and the client notices nothing. It is a full opening: Vauban checks the key, the rules and the approval again, and records the same justification. What belonged to the old visit does not follow: a call waiting for approval or a sealed mission must be sent again.

**When Vauban ends the visit.** A visit cut before its time (a supervisor, a changed rule, a removed right, a sanction) is never reopened by the shim: every request gets Vauban's refusal until a person starts the client again.

Hosted connectors that require MCP OAuth are not supported.

DTO and sequence: [`Vauban_MCP_Architecture_EN(1.1).md`, §7 The Agent View](../technical/Vauban_MCP_Architecture_EN(1.1).md#7-the-agent-view).

---

## Cutting access — do not mix these four

```mermaid
flowchart LR
  subgraph iam [IAM]
    Susp[Suspension — remove from group]
    Rev[Revocation — soft-delete user]
  end
  subgraph runtime [Runtime — not IAM]
    Env[Envelope pause]
    HitlDeny[HITL Deny]
  end
```

| Need | Action in Vauban | Effect |
|------|------------------|--------|
| Suspend (temporary) | Remove the user from the **group** on the MCP rule | Live MCP sessions cut; account remains |
| Revoke (final) | **Soft-delete** the user | Account tombstoned; sessions and keys dead; row kept for audit |
| Hard-delete | **Forbidden** | Traceability stays |
| Envelope | Automatic above 120 calls a minute in one visit | The extra call is refused (`-32029`), the visit goes on: wait and send it again |
| HITL Deny | Refuse one pending call | Session may continue for other tools |

Re-adding someone to the group does **not** resurrect the old `vbw_`. They need a **new Connect** (or a new API open).

When Vauban or an administrator cuts a visit, **User Zone → My Requests** shows its decision number, `D-…`, with a **Contest** button. The reason, who and when are in the audit log.

- **Subject** (the session owner): open and follow from **User Zone → My Requests**. Status is read-only at `/sessions/contestations/{uuid}`.
- **Reviewers**: claim / uphold / overturn stay under **Administration → MCP → Contestations** (separation of duties). The subject cannot open that nest.
- **Who may decide.** These people can never claim, uphold, overturn or take over a contestation:
  - the person who opened it, and the subject;
  - the author of the contested decision: the administrator who cut the visit (terminated it, changed its rule, group or asset, disapproved its tool, deactivated the user or revoked the key). When the cut came from the background check that an administrator's change started, that administrator is the author;
  - the administrator who removed the subject from the group whose removal took the visit's access away, even when another change cut the visit first;
  - the person who approved the visit.

  If the database could not name who was acting when the visit was cut, their identifier is kept with the visit. As long as it cannot be read, the page answers *Who made this decision cannot be read: nobody may review it for now. Try again later*.

  A cut Vauban made on its own (expiry, the 30-second safety check, a mission drift) has no author, but the approver is still excluded.
- **What an overturn gives back.** An overturn gives a group back only when the contested cut was made by that group's removal (or by a mission drift whose sanction removed the group). The subject is added back to the group, and that is written to the audit log. If adding fails, the page reads *Not applied — add the subject to the group manually*, and you add them yourself. An overturn of any other cut (a disapproved tool, a termination, a rule change) records the overturn only: *Decision overturned — no group to restore: this cut did not come from a group removal. The subject must Connect again*.
- **A claim expires.** A claimed contestation not decided within **24 hours** goes back to the queue as open, for any reviewer to claim. An administrator (`sessions:supervise` and `users:manage_admins`) can also **take over** another reviewer's claim from the contestation page. Both are audited.
- **Recorded before it is saved.** Opening, claiming, taking over, upholding and overturning a contestation, and each group an overturn gives back, are recorded in the audit log before they are saved. If the audit log does not confirm the action, nothing changes and you read "Nothing was changed: the audit log did not confirm this action. Try again." (a group the audit log refused is listed as not added back). An action recorded but overtaken (another reviewer was faster) is marked in the audit log as not applied.
- **One contestation per decision.** Uphold and overturn are final: My Requests then shows the outcome instead of **Contest**, and a new contestation of the same `D-…` is refused. New facts after an uphold go to an administrator, who can add the user back to the group (audited).

Opening a contestation emails reviewers; uphold / overturn emails the opener (and the subject if they are not the opener). **Claim does not mail.**

Compromised `vbn_…`: **Revoke** it under **API keys** (user menu) and create a new key — live MCP sessions opened with that key are cut immediately. See [`mcp_api_key_compromise.md`](../runbooks/mcp_api_key_compromise.md).

---

## What ends an agent's visit

When you remove someone's access, Vauban ends their open visits at once.
You do not have to wait for the visit to expire, and you do not have to
wait for the background check that runs every 30 seconds. The agent's
next tool call is refused, usually with `-32004` ("session terminated"),
sometimes with `-32003` if the proxy has already forgotten the visit.
Nothing reaches the MCP server after that. The visit's page shows an
access decision that names the reason, and the person can contest it like
any other cut.

The page of an ended visit says **Why it ended** and **Ended by**, and
links to the access decision when there is one. Its recording is shown
there too, also when the visit simply expired.

**Deleting the asset.** Every open visit on that asset ends, including
visits that were paused. The agent cannot open a new one either: hop 1
answers 404 because the asset is gone. If a HITL call was waiting for
approval on one of those visits, it disappears from `/sessions/mcp`, and
an approver who clicks **Approve** on a page they had left open gets
"HITL pending not found".

**Changing the certificate pin, the address or the transport.** Each open
visit learned the server's address and pin when it started and keeps
them in memory, so it would keep talking to the old server. Vauban
therefore ends every open visit on the asset as soon as you save a new
pin, host, port or transport. This is on purpose: after a key
compromise, an old visit must not keep talking to a server you no longer
trust. Agents simply open a new visit. Turning **Forward identity** on
or off ends the open visits for the same reason: a visit decided at its
start whether it names its caller. Renaming the asset or editing its
description ends nothing.

**Creating, editing or deleting an MCP access rule.** As soon as you
save an MCP rule under `/sessions/mcp/access` (or through the API), every
open MCP visit that rule covers ends, paused ones included, whether the
change took tools away or not. The agent receives *Session closed because
the access rule "…" was changed. Open a new session to continue.* and
opens a new visit, which gets the rule as it is now.

**Narrowing other access rules.** When you save a rule under
`/assets/access` that does not cover MCP, Vauban recomputes what each
open visit may still do. A visit that lost all its tools ends. A visit
that only lost some keeps running, and the removed tools are refused from
the next call (`-32001`).

**Removing the asset from a group, or deleting the group.** A rule
reaches an asset through its asset group. Taking the asset out of the
group, or deleting the group, ends the visits that relied on it, exactly
like deleting the rule.

**Removing the person from a group.** This is the suspension described
above. Their visits on assets reached through that group end at once.
Adding someone to a new group can also narrow what they may call, because
the tools of every rule are intersected. In that case their visits are
narrowed at once too.

**Revoking their key.** Every visit opened with that `vbn_` key ends, and
the key can no longer open new ones.

**Deleting their account.** All their visits and keys end, and the
account is kept as a tombstone for the audit trail.

**Ending a visit from the console.** Ending a visit takes effect at once, even while one of its calls waits for a HITL decision to be recorded: the kill switch never waits behind the visit's earlier messages.

**Why an old visit is never revived.** Giving access back (re-adding the
rule, the group or the member, putting the right pin back) does not bring
an ended visit back to life. The old `vbw_` bearer stays refused. The
agent opens a new visit, with a new justification, and that new visit is
checked against the rules as they are now.

---

## Limits to remember

- MCP justification is **always** required, even when SSH does not require one.
- Every MCP session has an end time (default 1 hour). After that it is cut.
- If an agent leaves before the answer to a call, the recording says `unknown` for that call: it may have run.
- If the recording page says *Incomplete recording*, the visit was cut before its recording was closed, or some events could not be written. When Vauban is stopped normally, the open visits are closed and sealed first, so their recordings are complete. If the MCP proxy crashed, Vauban seals what was recorded about five minutes later, and the page says *Incomplete recording*.
- While the audit log refuses events, or its service is stopped (no answer for 5 seconds), no visit opens and no call goes to the MCP server (`-32010` `recording_sync_failed`). Calls go on by themselves once it accepts events again.
- When MCP cannot run (its proxy stopped too many times, or never started), it stays off and the other services go on. An administrator reads why in the supervisor's log, fixes it and restarts Vauban.
- In a packaged install `[mcp].require_seal = true`: **every** tool needs an approved plan (Story + Contract), even one set to **Allow**, and a new plan once the mission is done. Set it to `false` and restart to ask for a plan only on the tools set to **Require plan**.
- When a tool is switched to **Require plan**, an approval given before for one call no longer passes: the agent must send a plan.
- Removing access cuts open visits at once (see "What ends an agent's visit"). About every 30 s Vauban also rechecks rights as a safety net, and resends the cut if the proxy missed it.
- One visit may send at most **120 tool calls a minute** (`initialize` and its notification count too; `tools/list` and `ping` do not); one more gets `-32029` `rate_limited`. Wait, then send it again: nothing is cut. This limit is the same for every asset and rule; no setting changes it.
- One tool call has **60 seconds** to answer, its turn and a new connection included (10 seconds for any other request); past it the agent gets `-32010` `upstream_timeout` and the call may still have run. A request, and an answer of the MCP server, hold at most **1 MiB** each. These limits are fixed too: a tool that works longer should start the job and offer a second tool that reads its result, and a tool that returns more should return it in pages.
- Vauban relays **tools** only. MCP resources, prompts, sampling, elicitation and batches are not supported: the agent gets `-32601` `method_not_found`.
- An agent that retries in a loop (a throttled call, a request answered `relay_busy`, a paused visit, a call still waiting for approval, a step already done, a method Vauban does not relay, a request before `initialize`) has only ten such requests a minute copied to the audit log one by one. The others are counted, by decision and reason, in one audit line (`mcp_throttle_coalesced`, or `mcp_refusals_coalesced` with the counts) written the next minute or when the visit ends. The visit's recording does the same for refused retries (throttled, `relay_busy`, paused, sent to the wrong door, unknown method, before `initialize`): ten a minute are recorded one by one, the rest in the same count line, so retrying cannot fill the recording and end the visit. Polls of a waiting call and replays of a done step are always recorded. A refusal by a rule (a tool not granted, arguments outside the schema) always reaches the audit log.
- If the agent changes name / version (`clientInfo`) mid-session, the session may be terminated.
- `/sessions/mcp` shows the arguments of each waiting call, to the approver and to the requester: secrets are masked, and characters that would not show or would reverse the text are written as codes (`\u{202e}`). Past 64 KiB they are cut and the first line says *INCOMPLETE*: deny the call if you need to read the rest. When something is masked, a line says *MASKED* and how many characters are hidden, for a call and for each step of a plan. If it adds that they hold command characters, the mask may cover more than a secret: deny the call if you did not expect it.
- A HITL approval covers one call with the arguments the human saw: other arguments are refused (`-32602` `hitl_args_mismatch`), and a visit holds at most 5 open requests (`-32032`).
- If the session recording cannot be written (full or failing disk), the proxy returns `-32010` `recording_sync_failed`. An approval whose call was never sent stays good for the retry. Vauban never runs a call it cannot record: the call is written first, then sent. If that first write fails, the MCP server never sees the call. If only the result cannot be written, the call ran and its result is withheld. The same applies to `initialize`, and to `tools/list`, which Vauban answers itself from the approved cards (the MCP server never receives it). Open a **new** hop 1 once the disk is fixed. A lost connection to the MCP server (after a long HITL wait or a server restart) is **not** this case: Vauban retries the same `vbw_` on a new connection by itself.
- A visit's recording holds at most 256 MiB. An agent that reaches it (large arguments or answers in a loop) is stopped: that request and every later one get `-32004` with `data.reason` `recording_limit` and the message "Session closed because its recording reached the size limit. Open a new session to continue.", and `/sessions/mcp` shows the visit terminated. Nothing is lost silently: a call already sent keeps its result in the recording, and the end of the recording says it is partial and how many events it refused (`refused_events`). Open a new hop 1 to continue.
- An agent that keeps asking for what it is not allowed (tools not granted or not approved, arguments outside the schema, forbidden or unknown keys, refused ids, calls outside its plan or mission, HITL refusals) is stopped after more than 100 such refusals within a minute: the request past the limit gets its own refusal, every later one gets `-32004` with `data.reason` `refusal_flood` and the message "Session closed because too many of its calls were refused. Open a new session to continue.", and `/sessions/mcp` shows the visit terminated (reason `refusal_flood`). Refusals the agent is right to retry never count: a throttled call, a request answered `relay_busy`, a paused visit, a call waiting for approval, Vauban's access service unreachable, a step still in flight, a server Vauban cannot verify, a tool quarantined because the MCP server changed it. A call outside a sealed mission is not counted either: it ends the visit with the mission-drift sanction instead, even right after many refusals. Open a new hop 1 to continue.
- Recordings never hold secrets in clear. The agent and the MCP server exchange them as they are, but the recording (JSONL, player, audit log) shows `***` in their place: values under sensitive names (`password`, `api-key`, `X-Api-Key`, `credentials`, `privateKey`, `SecretAccessKey`, …), and secrets inside any text (`Bearer …`, `Basic …`, a JWT, `sk_live_…`, `sk_test_…`, `github_pat_…`, `ghp_…`, `xoxb-…`, `AKIA…`, private-key blocks, `PGPASSWORD=…` with the name kept, the password of a URL, `?access_token=…`). A refused call keeps only the size and hash of its arguments (`{"bytes": …, "blake3": …}`), never the arguments themselves.
- The player shows terminal control characters that an agent or an MCP server put in a call or an answer (DEL, and the 8-bit controls U+0080..U+009F such as the CSI U+009B) as text, for example `\u009b2J`: they never clear the screen or change what the player shows. The JSONL keeps the exact characters.
- Supervisors with a mailbox get HITL / Mission Seal / contestation / drift / changed-tool mail. HITL and contestation review mail goes only to accounts whose role has `sessions:supervise` (the people who can decide), never to the requester. Empty mailbox or mailer off: no email, the action is still recorded. If Vauban cannot read who supervises (access service down), nobody is mailed, the request still waits on `/sessions/mcp`, and the web log records at error level that the reviewers were not mailed.

---

## Where next

| Need | Document |
|------|----------|
| Hops, hop-2 exposure, errors, recording | [`Vauban_MCP_Architecture_EN(1.1).md`](../technical/Vauban_MCP_Architecture_EN(1.1).md) |
| Story / Contract / drift | [`Vauban_MCP_Architecture_EN(1.1).md`, §6](../technical/Vauban_MCP_Architecture_EN(1.1).md#6-human-in-the-loop-and-mission-seal) |
| Agent `tools/list` DTO | [`Vauban_MCP_Architecture_EN(1.1).md`, §7](../technical/Vauban_MCP_Architecture_EN(1.1).md#7-the-agent-view) |
| Why no MCP OAuth | [`009-mcp-no-oauth-for-now.md`](../adr/009-mcp-no-oauth-for-now.md) |
| Why the upstream is always HTTPS | [`Vauban_MCP_Architecture_EN(1.1).md`](../technical/Vauban_MCP_Architecture_EN(1.1).md) |
| Compromised `vbn_` | [`mcp_api_key_compromise.md`](../runbooks/mcp_api_key_compromise.md) |
| Tool changed upstream | [`Vauban_MCP_Architecture_EN(1.1).md`, §5.4](../technical/Vauban_MCP_Architecture_EN(1.1).md#54-approved-tool-cards-and-change-signals) |
| FreeBSD staging | [`mcp_staging_gwt_acceptance.md`](../runbooks/mcp_staging_gwt_acceptance.md) |
