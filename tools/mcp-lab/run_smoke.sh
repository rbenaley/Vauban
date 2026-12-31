#!/usr/bin/env bash
# run_smoke.sh -- every scripted MCP runbook check on the local lab, in order.
#
#   VAUBAN_VBN_KEY=vbn_... ./run_smoke.sh            # every scripted section
#   SMOKE_SLOW=1 VAUBAN_VBN_KEY=vbn_... ./run_smoke.sh   # + T.3, R.2, R.3 (about 8 min more)
#
# 0. checks vauban_identity.py, the verifier section T relies on;
# 1. puts this folder's mcp-ops server on $MCP_OPS_PORT (default 19002; it
#    logs what it gets). Certificates and data: $MCP_LAB_CERT_DIR and
#    $MCP_OPS_DATA_DIR when set, else a local lab/ tree when one exists
#    (so an asset pinned against it keeps its pin), else this folder's
#    .certs and mcp-ops/data;
# 2. finds the "mcp ops" asset, unless VAUBAN_MCP_ASSET is set;
# 3. runs the smoke scripts in smoke/: refusals (O.2, Q.1 to Q.8, V.1, W2.1 to W2.3, W3, W4.1),
#    server cards (S.1, P.1, P.4, G.3; P.2, P.3, R.1 to R.3 on request),
#    identity (T.2, T.3), hop 2 edges (J.3).
#
# Prerequisites: the asset with Forward identity on (T fails otherwise),
# every lab tool approved, and `create_task`, `list_tasks` and `slow_echo`
# granted (checked before any section runs).
#
# The vbn_ key comes from the environment and is never printed. It belongs
# to a user granted the asset; creating it is a web step (password + TOTP).
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LAB="$REPO/lab"
DB="${VAUBAN_DATABASE_URL:-postgresql://vauban:vauban@localhost/vauban}"
VAUBAN_URL="${VAUBAN_URL:-https://localhost:8443}"
MCP_OPS_HOST="${MCP_OPS_HOST:-127.0.0.1}"
MCP_OPS_PORT="${MCP_OPS_PORT:-19002}"
MCP_OPS_URL="${MCP_OPS_URL:-https://$MCP_OPS_HOST:$MCP_OPS_PORT}"
if [[ -d "$LAB/.certs" ]]; then
  MCP_LAB_CERT_DIR="${MCP_LAB_CERT_DIR:-$LAB/.certs}"
  MCP_OPS_DATA_DIR="${MCP_OPS_DATA_DIR:-$LAB/mcp-ops/data}"
else
  MCP_LAB_CERT_DIR="${MCP_LAB_CERT_DIR:-$HERE/.certs}"
  MCP_OPS_DATA_DIR="${MCP_OPS_DATA_DIR:-$HERE/mcp-ops/data}"
fi
export VAUBAN_URL VAUBAN_WEB_URL="${VAUBAN_WEB_URL:-$VAUBAN_URL}" MCP_OPS_URL MCP_LAB_CERT_DIR MCP_OPS_DATA_DIR
PY="$HERE/.venv/bin/python3"
[[ -x "$PY" ]] || PY="$LAB/.venv/bin/python3"
[[ -x "$PY" ]] || PY="$(command -v python3)"

say() { printf '\033[34m[smoke]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[smoke]\033[0m %s\n' "$*" >&2; exit 2; }

[[ "${VAUBAN_VBN_KEY:-}" == vbn_* ]] || die "set VAUBAN_VBN_KEY (a vbn_ key of a user granted the MCP asset)"
curl -ksf "$VAUBAN_URL/health" >/dev/null || die "Vauban does not answer at $VAUBAN_URL/health: start it first"

# 0. the verifier of section T
"$PY" "$HERE/test_vauban_identity.py" 2>&1 || die "vauban_identity.py fails its own tests (cryptography 47 or later?): pip install -r requirements.txt"

# 1. this folder's mcp-ops on $MCP_OPS_PORT
if ! curl -ksf "$MCP_OPS_URL/lab/seen" >/dev/null 2>&1; then
  say "switching $MCP_OPS_HOST:$MCP_OPS_PORT to tools/mcp-lab/mcp-ops (certificates: $MCP_LAB_CERT_DIR)"
  [[ -x "$LAB/mcp-ops/start.sh" ]] && "$LAB/mcp-ops/start.sh" stop >/dev/null 2>&1
  mkdir -p "$HERE/.logs" "$HERE/.pids"
  nohup "$PY" "$HERE/mcp-ops/server.py" --host "$MCP_OPS_HOST" --port "$MCP_OPS_PORT" \
    >"$HERE/.logs/mcp-ops.log" 2>&1 &
  echo $! >"$HERE/.pids/mcp-ops.pid"
  for _ in $(seq 1 30); do
    curl -ksf "$MCP_OPS_URL/lab/seen" >/dev/null 2>&1 && break
    sleep 0.5
  done
  curl -ksf "$MCP_OPS_URL/lab/seen" >/dev/null 2>&1 || die "mcp-ops did not start: $HERE/.logs/mcp-ops.log"
fi

# 2. the asset
if [[ -z "${VAUBAN_MCP_ASSET:-}" ]]; then
  VAUBAN_MCP_ASSET="$(psql "$DB" -tAc "SELECT uuid FROM assets WHERE asset_type='mcp' AND NOT is_deleted AND port=$MCP_OPS_PORT ORDER BY created_at LIMIT 1")"
  [[ -n "$VAUBAN_MCP_ASSET" ]] || die "no MCP asset on port $MCP_OPS_PORT: ./mcp-ops/start.sh seed, then Discover + Approve"
fi
# The agent client reads its grants as the key's owner.
if [[ -z "${VAUBAN_SEED_USER:-}" ]]; then
  key_hash="$(printf '%s' "$VAUBAN_VBN_KEY" | "$PY" -c 'import hashlib,sys; print(hashlib.sha3_256(sys.stdin.buffer.read()).hexdigest())')"
  VAUBAN_SEED_USER="$(psql "$DB" -tAc "SELECT u.username FROM api_keys k JOIN users u ON u.id = k.user_id WHERE k.key_hash = '$key_hash' AND k.is_active")"
  [[ -n "$VAUBAN_SEED_USER" ]] || die "this vbn_ key is unknown or inactive in $DB"
fi
# Sections O.2, G.3, P and R call create_task without a mission: a rule that
# requires a plan for it would fail them for a reason the smoke does not test.
plan_rules="$(psql "$DB" -tAc "SELECT string_agg(DISTINCT r.name, ', ') FROM access_rules r JOIN asset_asset_groups g ON g.asset_group_id = r.asset_group_id JOIN assets a ON a.id = g.asset_id WHERE a.uuid = '$VAUBAN_MCP_ASSET' AND r.is_active AND 'create_task' = ANY(r.mcp_require_plan_tools)")"
[[ -z "$plan_rules" ]] || die "access rule(s) $plan_rules require a plan for create_task: clear it from \"Require plan\" for the run"
# The sections call these tools as granted ones: a tool the catalog does not
# approve, or that no active rule of the asset grants, would fail a dozen
# checks with tool_not_allowed for a reason the smoke does not test.
SMOKE_TOOLS="create_task list_tasks slow_echo"
missing="$(psql "$DB" -tAc "SELECT string_agg(t, ', ' ORDER BY t) FROM unnest(string_to_array('$SMOKE_TOOLS', ' ')) t WHERE NOT EXISTS (SELECT 1 FROM assets a, jsonb_array_elements(a.connection_config->'mcp_tool_catalog') c WHERE a.uuid = '$VAUBAN_MCP_ASSET' AND c->>'name' = t AND c->>'status' = 'approved') OR NOT EXISTS (SELECT 1 FROM access_rules r JOIN asset_asset_groups g ON g.asset_group_id = r.asset_group_id JOIN assets a ON a.id = g.asset_id WHERE a.uuid = '$VAUBAN_MCP_ASSET' AND r.is_active AND t = ANY(r.mcp_allowed_tools))")"
[[ -z "$missing" ]] || die "tool(s) $missing must be approved on the asset and granted by an active access rule of it (Allowed tools) for the run"
export VAUBAN_SEED_USER VAUBAN_MCP_ASSET VAUBAN_VBN_KEY VAUBAN_DATABASE_URL="$DB"
say "asset $VAUBAN_MCP_ASSET"

# 3. the smoke scripts
status=0
for script in smoke_refusals smoke_server_cards smoke_recording_identity smoke_hop2_edges; do
  say "$script"
  "$PY" "$HERE/smoke/$script.py" || status=1
done
[[ $status -eq 0 ]] && say "all scripted checks passed" || say "some checks FAILED (see above)"
exit $status
