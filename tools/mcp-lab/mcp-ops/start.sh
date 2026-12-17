#!/usr/bin/env bash
# start.sh -- task-list MCP upstream (Streamable HTTP :19002).
#
#   ./start.sh            # start
#   ./start.sh stop       # stop
#   ./start.sh restart    # stop + start
#   ./start.sh status     # /health
#   ./start.sh seed       # Vauban asset + rule (group of $VAUBAN_LAB_USER)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PID_DIR="$ROOT/.pids"
LOG_DIR="$ROOT/.logs"
PID_FILE="$PID_DIR/mcp-ops.pid"
LOG_FILE="$LOG_DIR/mcp-ops.log"
HOST="${MCP_OPS_HOST:-127.0.0.1}"
PORT="${MCP_OPS_PORT:-19002}"
SCHEME="$([[ "${MCP_LAB_TLS:-1}" == "0" ]] && echo http || echo https)"
HEALTH_URL="${SCHEME}://${HOST}:${PORT}/health"
DB="${VAUBAN_DATABASE_URL:-postgresql://vauban:vauban@localhost/vauban}"
LAB_USER="${VAUBAN_LAB_USER:-admin}"

ASSET_NAME="local mcp ops"
ASSET_GROUP_NAME="local mcp ops asset group"
ASSET_GROUP_SLUG="local-mcp-ops-asset-group"
RULE_NAME="local mcp ops rule"

# Never write a fantasy tool matrix. Modes are set in the UI after
# Discover + Approve of the catalogue.

info() { printf '\033[34m[mcp-ops]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[mcp-ops]\033[0m %s\n' "$*"; }
err()  { printf '\033[31m[mcp-ops]\033[0m %s\n' "$*" >&2; }

ensure_venv() {
  local py="$ROOT/.venv/bin/python3"
  if [[ ! -x "$py" ]] || ! "$py" -c 'import aiohttp' 2>/dev/null; then
    if [[ -d "$ROOT/.venv" ]]; then
      info "Lab venv invalid or incomplete: recreating..."
      rm -rf "$ROOT/.venv"
    else
      info "Creating the lab venv..."
    fi
    python3 -m venv "$ROOT/.venv"
    "$ROOT/.venv/bin/pip" install -q -r "$ROOT/requirements.txt"
  fi
  # shellcheck disable=SC1091
  source "$ROOT/.venv/bin/activate"
}

running_pid() {
  local pid=""
  if [[ -f "$PID_FILE" ]]; then
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      echo "$pid"
      return 0
    fi
  fi
  return 1
}

do_start() {
  local pid
  if pid="$(running_pid)"; then
    ok "Already running (PID $pid): $HEALTH_URL"
    return 0
  fi
  ensure_venv
  mkdir -p "$PID_DIR" "$LOG_DIR"
  if curl -ksf --max-time 1 "$HEALTH_URL" >/dev/null 2>&1; then
    err "Port $PORT already answers but there is no pidfile: stop that process or change MCP_OPS_PORT."
    return 1
  fi
  info "Starting (log: $LOG_FILE)..."
  # New session: otherwise the parent shell's process group kills the server
  # as soon as start.sh exits.
  python3 - "$ROOT" "$HERE" "$HOST" "$PORT" "$LOG_FILE" "$PID_FILE" <<'PY'
import os, subprocess, sys
root, here, host, port, log_path, pid_path = sys.argv[1:7]
with open(log_path, "a", encoding="utf-8") as log:
    proc = subprocess.Popen(
        [os.path.join(root, ".venv", "bin", "python3"), os.path.join(here, "server.py"),
         "--host", host, "--port", port],
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        cwd=here,
    )
with open(pid_path, "w", encoding="utf-8") as f:
    f.write(str(proc.pid))
PY
  local waited=0
  while (( waited < 10 )); do
    if curl -ksf --max-time 1 "$HEALTH_URL" >/dev/null 2>&1; then
      ok "Task MCP upstream ready: ${SCHEME}://${HOST}:${PORT}/mcp (PID $(cat "$PID_FILE"))"
      return 0
    fi
    sleep 0.2
    waited=$((waited + 1))
  done
  err "No /health answer. Log:"
  tail -20 "$LOG_FILE" >&2 || true
  return 1
}

do_stop() {
  local pid
  if ! pid="$(running_pid)"; then
    info "Not running."
    rm -f "$PID_FILE"
    return 0
  fi
  info "Stopping (PID $pid)..."
  kill -TERM "$pid" 2>/dev/null || true
  local waited=0
  while kill -0 "$pid" 2>/dev/null; do
    if (( waited >= 5 )); then
      kill -KILL "$pid" 2>/dev/null || true
      break
    fi
    sleep 0.2
    waited=$((waited + 1))
  done
  rm -f "$PID_FILE"
  ok "Stopped."
}

do_status() {
  local pid
  if pid="$(running_pid)"; then
    ok "PID $pid"
    if curl -ksf --max-time 2 "$HEALTH_URL" >/dev/null; then
      ok "Health: $HEALTH_URL -> OK"
    else
      err "Health: $HEALTH_URL -> unreachable"
      return 1
    fi
  else
    info "Not running."
    return 1
  fi
}

do_seed() {
  command -v psql >/dev/null 2>&1 || { err "psql is required for seed"; return 1; }
  local user_id group_id
  user_id="$(psql "$DB" -tAc "SELECT id FROM users WHERE username='${LAB_USER}' AND is_deleted=false AND is_active=true LIMIT 1" | tr -d '[:space:]')"
  [[ -n "$user_id" ]] || { err "user ${LAB_USER} not found"; return 1; }
  group_id="$(psql "$DB" -tAc "
    SELECT ug.group_id FROM user_groups ug
    JOIN vauban_groups g ON g.id = ug.group_id
    JOIN access_rules ar ON ar.user_group_id = g.id
    WHERE ug.user_id = $user_id AND ar.name = 'local mcp rule'
    LIMIT 1
  " | tr -d '[:space:]')"
  if [[ -z "$group_id" ]]; then
    group_id="$(psql "$DB" -tAc "SELECT group_id FROM user_groups WHERE user_id=$user_id LIMIT 1" | tr -d '[:space:]')"
  fi
  [[ -n "$group_id" ]] || { err "${LAB_USER} is in no group"; return 1; }

  psql "$DB" -v ON_ERROR_STOP=1 <<SQL
BEGIN;

INSERT INTO asset_groups (uuid, name, slug, kind, color, icon, description)
SELECT gen_random_uuid(), '$ASSET_GROUP_NAME', '$ASSET_GROUP_SLUG', 'static', '#0ea5e9', 'server',
       'Lab task-list MCP (:19002), separate from local mcp server'
WHERE NOT EXISTS (
  SELECT 1 FROM asset_groups WHERE slug = '$ASSET_GROUP_SLUG' AND is_deleted = false
);

INSERT INTO assets (
  uuid, name, hostname, port, asset_type, status, description,
  connection_username, connection_config, created_by_id
)
SELECT
  gen_random_uuid(),
  '$ASSET_NAME',
  '127.0.0.1',
  $PORT,
  'mcp',
  'online',
  'Lab MCP: task list CRUD (in-memory)',
  'mcp',
  '{"auth_type":"none","allowed_tools":[],"forward_identity_headers":false}'::jsonb,
  $user_id
WHERE NOT EXISTS (
  SELECT 1 FROM assets WHERE name = '$ASSET_NAME' AND is_deleted = false
);

INSERT INTO asset_asset_groups (asset_id, asset_group_id)
SELECT a.id, ag.id
FROM assets a, asset_groups ag
WHERE a.name = '$ASSET_NAME' AND a.is_deleted = false
  AND ag.slug = '$ASSET_GROUP_SLUG' AND ag.is_deleted = false
ON CONFLICT DO NOTHING;

INSERT INTO access_rules (
  name, description, user_group_id, asset_group_id, allowed_protocols,
  is_active, priority, created_by_id
)
SELECT
  '$RULE_NAME',
  'Lab task-list MCP: set the modes after Discover + Approve of the catalogue',
  $group_id,
  ag.id,
  ARRAY['mcp']::text[],
  true,
  10,
  $user_id
FROM asset_groups ag
WHERE ag.slug = '$ASSET_GROUP_SLUG' AND ag.is_deleted = false
ON CONFLICT (user_group_id, asset_group_id) DO UPDATE
  SET allowed_protocols = ARRAY['mcp']::text[],
      is_active = true,
      priority = 10,
      name = EXCLUDED.name,
      updated_at = NOW();

COMMIT;

SELECT a.uuid::text || '  ' || a.name || '  ' || a.hostname || ':' || a.port::text
FROM assets a
WHERE a.name = '$ASSET_NAME' AND a.is_deleted = false;
SQL
  ok "Asset \"$ASSET_NAME\" + rule \"$RULE_NAME\" (group #$group_id)."
  info "Discover + Approve the tools, then set the modes. Never call :19002 directly."
}

case "${1:-start}" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_stop; do_start ;;
  status)  do_status ;;
  seed)    do_seed ;;
  *) err "Usage: $0 [start|stop|restart|status|seed]"; exit 2 ;;
esac
