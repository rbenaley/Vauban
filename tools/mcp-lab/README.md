# MCP lab tools

What the MCP staging runbook (`docs/runbooks/mcp_staging_gwt_acceptance.md`)
uses to replay its sections on a local lab. Not packaged, never deployed.

| Path | What it is |
|---|---|
| `mcp-ops/server.py` | Test MCP server (task tools, `slow_echo`, `backup`, `drop`). Its behaviour is switched from loopback through `POST /lab/mode` (see the runbook, "Lab triggers"). |
| `mcp-ops/ops_tools.py` | Tools of a production-like server, to attack Vauban with: ones that change things (`refund_order`, `deploy_service`; `side_effects` counts what really ran), fake secrets (`read_config`), every way an answer can fail (`fail`), hostile text (`hostile_text`), big and deep answers, a server that asks the client, long work with progress |
| `mcp-ops/start.sh` | `start`, `stop`, `status`, `seed`: runs the server on `127.0.0.1:19002` (TLS, self-signed under `.certs/`) and seeds the "local mcp ops" asset, group and rule for `$VAUBAN_LAB_USER` (default `admin`) in `$VAUBAN_DATABASE_URL` (default the lab database). |
| `agent/` | Minimal Vauban MCP client (hop 1, direct relay and tunnel) used by the smoke scripts. |
| `smoke/smoke_refusals.py` | Runbook O.2, Q.1 to Q.8, V.1, W2.1 to W2.3, W3.1 or W3.2 (the asset's transport): what Vauban refuses before the server, proved by its error shape and the server's counters before and after (V.1: the server did get the call whose empty answer Vauban refuses; W2: a hundred and one refusals end the visit with `refusal_flood`; W3: with eight calls of a visit in flight a ninth is answered `relay_busy` at once and never reaches the server; needs `slow_echo` granted). |
| `smoke/smoke_server_cards.py` | Runbook S.1, P.1, P.4, G.3 and, on request, P.2, P.3, R.1 to R.3: the approved cards the agent reads and the comparisons of the server's own. A tool counts as gone only from a `tools/list` Vauban answered (HTTP 200, a `result` whose `tools` is a list). Waits on the server's counters and the JSONL (one comparison per server per minute), so it takes a few minutes. |
| `smoke/smoke_recording_identity.py` | Runbook T.2: the signed identity the server verifies, with `vauban_identity.py`. T.3 and the changed signature only run that verifier on inputs the script chose: printed as `self`, counted apart from the Vauban checks. |
| `smoke/smoke_hop2_edges.py` | Runbook J.3: `initialize` first, before any other request. |
| `smoke/smoke_common.py` | Helpers shared by the smoke scripts. Each script prints `ok` or `FAIL` per check and the count, then the self-checks apart. |
| `run_smoke.sh` | Puts this server on `$MCP_OPS_PORT` (certificates and data from `MCP_LAB_CERT_DIR` / `MCP_OPS_DATA_DIR`, else a local `lab/` tree when one exists so an asset pinned against it keeps its pin, else this folder's `.certs` and `mcp-ops/data`), finds the asset, runs the four smoke scripts. |
| `vauban_identity.py` | The reference verifier of `X-Vauban-Identity` (ADR 015: RFC 10073, `id-MLDSA65-Ed25519-SHA512`). An MCP server may copy it; it needs `cryptography` 47 or later. `--self-test` runs the vector of the RFC. |
| `test_vauban_identity.py` | Its tests: the RFC vector, a token signed by Vauban, the forgeries. `run_smoke.sh` runs them first. |
| `lab_tls.py` | Self-signed certificates and SPKI pins for the lab services. |

## Prerequisites

- Vauban running with `[mcp].enabled = true`, and the lab asset ("local
  mcp ops", seeded by `./mcp-ops/start.sh seed`) discovered.
- **Forward identity** on for the asset, saved with vauban-vault running
  so it has an identity public key (runbook T.1, a web step: T fails,
  never skips, otherwise).
- Every lab tool approved on the asset page; `create_task`,
  `list_tasks` and `slow_echo` granted on the access rule, which must
  not require a plan for `create_task` (`run_smoke.sh` checks both
  before any section runs).
- A `vbn_` API key of the user that rule grants (a web step, password
  and TOTP).
- No other visit of the asset open during the run (S.1 waits for a
  minute with no comparison).

## Use

```bash
cd tools/mcp-lab
VAUBAN_LAB_USER=<your lab user> ./mcp-ops/start.sh seed
./mcp-ops/start.sh start
# After Discover + Approve in the web UI, with a vbn_ key of a granted user:
VAUBAN_VBN_KEY=... ./run_smoke.sh
SMOKE_SLOW=1 VAUBAN_VBN_KEY=... ./run_smoke.sh     # + T.3, R.2, R.3
```

The access rule that grants the asset must not require a plan for
`create_task` (sections O.2, G.3, P and R call it without a mission): clear it
from "Require plan" in the rule for the run. `run_smoke.sh` refuses to
start while it is set, and says so.

The server also answers, from loopback only, `GET /lab/seen` (the last
requests as received, `X-Vauban-Identity` included, and `bearer_ok`
when a bearer is required) and counts every method in `GET /stats`
(`methods`). `POST /lab/mode` with `{"require_bearer": "<secret>"}`
makes it refuse (HTTP 401) every request without
`Authorization: Bearer <secret>`, like a server reachable only through
Vauban (runbook Z). `MCP_OPS_DATA_DIR` and
`MCP_LAB_CERT_DIR` point it at another data or certificate tree.

## Environment variables

Every variable is optional except `VAUBAN_VBN_KEY`. `run_smoke.sh` finds
`VAUBAN_MCP_ASSET` and `VAUBAN_SEED_USER` itself when they are not set.

| Variable | Read by | Default | Meaning |
|---|---|---|---|
| `VAUBAN_VBN_KEY` | `run_smoke.sh`, smoke scripts | (none, required) | The `vbn_` API key of a user granted the MCP asset. Never printed. |
| `VAUBAN_MCP_ASSET` | `run_smoke.sh`, smoke scripts | first MCP asset on port 19002 | UUID of the "mcp ops" asset the smoke scripts open visits on. |
| `VAUBAN_URL` | `run_smoke.sh`, smoke scripts | `https://localhost:8443` | Base URL of vauban-web. `run_smoke.sh` also passes it as `VAUBAN_WEB_URL` unless that is set. |
| `VAUBAN_WEB_URL` | `agent/vauban_client.py` | `https://localhost:8443` | Same thing as `VAUBAN_URL`, read by the agent client. If you change one, set both to the same value. |
| `VAUBAN_TLS_VERIFY` | `agent/vauban_client.py` | `0` | `1`, `true` or `yes` checks certificates on hop 2: the MCP proxy in direct mode, the outer WebSocket in tunnel mode. Hop 1 always skips the check (`curl -k`). The lab certificates are self-signed, so the default is off. |
| `VAUBAN_HITL_POLL_SEC` | `agent/vauban_client.py` | `1.5` | Seconds between two retries of a call that waits for a human Approve. |
| `VAUBAN_HITL_MAX_ATTEMPTS` | `agent/vauban_client.py` | `120` | Retries of a call waiting for Approve before the client gives up. |
| `VAUBAN_MCP_ASSET_NAME` | `agent/vauban_client.py` | `local mcp ops` | Asset the client uses when it is given no UUID (name match, case ignored). |
| `VAUBAN_MCP_ASSET_UUID` | `agent/vauban_client.py` | (empty) | Asset UUID; wins over `VAUBAN_MCP_ASSET_NAME`. The smoke scripts pass `VAUBAN_MCP_ASSET` directly instead. |
| `VAUBAN_SEED_USER` | `run_smoke.sh`, `agent/vauban_client.py`, `smoke_recording_identity.py` | `run_smoke.sh`: the owner of `VAUBAN_VBN_KEY`; client: `admin` | User whose access rule the client reads from the database. It must be the key's owner: section T checks the signed `name` against it (and `sub` against its UUID). |
| `VAUBAN_DATABASE_URL` | all scripts | `postgresql://vauban:vauban@localhost/vauban` | Lab database used with `psql`. The shell's `DATABASE_URL` is never read. |
| `VAUBAN_RECORDINGS` | smoke scripts | `<repo>/recordings` | Recording tree the smoke scripts read the visits' JSONL from. |
| `VAUBAN_LAB_USER` | `mcp-ops/start.sh seed` | `admin` | User whose group gets the seeded access rule. |
| `MCP_LAB_TLS` | `lab_tls.py`, `mcp-ops/start.sh`, `agent/vauban_client.py` | `1` | `0` runs the lab MCP servers over plain HTTP. |
| `MCP_LAB_CERT_DIR` | `lab_tls.py` | `tools/mcp-lab/.certs` | Certificate tree. When unset, `run_smoke.sh` uses a local `lab/.certs` if it exists (so the pinned keys stay the same), else this folder's `.certs`. |
| `MCP_OPS_DATA_DIR` | `mcp-ops/server.py` | `tools/mcp-lab/mcp-ops/data` | Data tree of the test server. When unset, `run_smoke.sh` uses a local `lab/mcp-ops/data` next to `lab/.certs`, else this folder's `mcp-ops/data`. |
| `MCP_OPS_HOST`, `MCP_OPS_PORT` | `mcp-ops/server.py`, `mcp-ops/start.sh`, `run_smoke.sh` | `127.0.0.1`, `19002` | Where the test server listens. |
| `MCP_OPS_URL` | `run_smoke.sh`, smoke scripts, `agent/vauban_client.py` | `https://127.0.0.1:19002` | URL of the test server, for its lab endpoints (`/lab/mode` and `/lab/seen`, loopback only; `/stats`). |
| `MCP_UPSTREAM_URL` | `agent/vauban_client.py` | `https://127.0.0.1:19001` | URL of the other lab MCP server (health check and stats only). |
| `VAUBAN_MCP_CLIENT_NAME`, `VAUBAN_MCP_CLIENT_VERSION` | `agent/vauban_client.py` | `vauban-ollama-agent`, `1.0.0` | `clientInfo` sent on `initialize`. |
| `OLLAMA_HOST` | `agent/vauban_client.py` | `http://127.0.0.1:11434` | Only used by the client's `stack_health()`. |
| `SMOKE_SLOW` | `smoke_recording_identity.py`, `smoke_server_cards.py` | (off) | `1` also replays a T.3 header after 66 s (otherwise the verifier is asked past `exp` and the clock skew) and runs R.2/R.3 (about 8 minutes). Section T fails, never skips, when Forward identity is off. |
| `SMOKE_DRIFT` | `smoke_server_cards.py` | (off) | `1` also runs P.2: `list_tasks` changes on the server and is quarantined. An administrator must approve it again on the asset page before the next run. |
| `SMOKE_DRIFT_P3` | `smoke_server_cards.py` | (off) | `1` also runs P.3: `list_tasks` disappears from the server's list and is quarantined (`live_fp` `absent`). Same effect as `SMOKE_DRIFT`. |
| `SMOKE_DRIFT_R1` | `smoke_server_cards.py` | (off) | `1` also runs R.1: same effect as `SMOKE_DRIFT`. Set at most one of `SMOKE_DRIFT`, `SMOKE_DRIFT_P3`, `SMOKE_DRIFT_R1`: the script refuses two. |

The key is read from the environment and never printed. Steps that need a
web login (password and TOTP) stay manual: the runbook says which.
