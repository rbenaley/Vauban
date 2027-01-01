#!/usr/bin/env bash
# MCP code never hands a credential to `tracing`: the upstream bearer, the
# vault blob, session tokens, `vbw_` / `vbn_` bearers, raw request headers.
# Message text may name them ("session token verify failed"); a field or
# format argument may not. Each tracing macro is joined across lines, its
# string literals removed but for the names they print (`{session_token}`),
# then the remaining tokens are checked. The rule is first tried on a call
# of each kind (`trial`).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

# Every production module that handles MCP, found and not listed by hand: a
# new one is read the day it is written. `asset_credentials.rs` seals the
# secrets of every asset, those of an MCP server included.
files=()
while IFS= read -r f; do files+=("$f"); done < <(
  find shared/src vauban-*/src -name '*.rs' |
    grep -E '^(vauban-proxy-mcp|vauban-mcp)/src/|/([a-z_]*_)?mcp(_[^/]*)?\.rs$|/(asset_credentials|pipe_writer)\.rs$' |
    grep -vE '(_tests?|/test_(upstream|support))\.rs$' | sort)
for must in vauban-web/src/handlers/mcp_relay.rs vauban-web/src/ipc/proxy_mcp_data.rs \
  shared/src/pipe_writer.rs vauban-web/src/services/recording_hydrator/mcp_*.rs \
  vauban-web/src/handlers/api/mcp_sessions.rs shared/src/mcp_policy.rs \
  vauban-web/src/services/asset_credentials.rs; do
  if [[ " ${files[*]} " != *" $must "* ]]; then
    echo "[lint] an MCP module is not read: $must" >&2
    exit 1
  fi
done

macros() {
  awk 'FNR == 1 { skip=0; held=0; inmac=0 }
       skip { next }
       /^#\[cfg\(test\)\]$/ { held=1; next }
       held { held=0; if ($0 ~ /^(pub(\(crate\))? )?mod [A-Za-z0-9_]+ \{/) { skip=1; next } }
       {
         if (!inmac && $0 ~ /(trace|debug|info|warn|error)!\(/) { inmac=1; buf=""; depth=0; start=FNR }
         if (inmac) {
           buf = buf " " $0
           n = split($0, ch, "")
           for (i = 1; i <= n; i++) { if (ch[i] == "(") depth++; else if (ch[i] == ")") depth-- }
           if (depth <= 0) { print FILENAME ":" start ":" buf; inmac=0 }
         }
       }' "$@"
}

forbidden='bearer|credential|session_token|token_key|authorization|password|plaintext|secret|[^a-z_]token[^a-z_]|headers|vbw_|vbn_|raw_key'
# The values a call prints: its text goes, the `{names}` in it stay.
hits() {
  macros "$@" | perl -pe '
    s/"((?:[^"\\]|\\.)*)"/my $t = $1; $t =~ s!\{\{|\}\}!!g; " " . join(" ", $t =~ m!\{([A-Za-z_]\w*)!g) . " "/ge' \
    | grep -i -E "^[^:]*:[0-9]+:.*($forbidden)" || true
}

trial="$(mktemp)"
trap 'rm -f "$trial"' EXIT
cat > "$trial" <<'RS'
    warn!("session token {session_token} refused");
    warn!("refused {credential:?}");
    warn!(token = %bearer, "refused");
    warn!(
        "refused {}",
        plaintext
    );
    warn!("session token refused {{password}} {error}");
    warn!(error = %e, "no bearer: {}", why);
RS
if [[ "$(hits "$trial" | cut -d: -f2 | tr '\n' ' ')" != "1 2 3 4 " ]]; then
  echo "[lint] the check no longer sees a credential it must see:" >&2
  hits "$trial" >&2
  exit 1
fi

# Nor what the agent wrote: its method, a refused key, the name of a step.
agent_text() {
  macros "$@" | perl -pe 's/"(?:[^"\\]|\\.)*"//g; s/method = logged_method\(&?method\)//g' \
    | grep -E '^[^:]*:[0-9]+:.*([^A-Za-z_.]method[^A-Za-z_(]|step_id|refused\.key|\.detail\(\))' || true
}
cat > "$trial" <<'RS'
    warn!(session_id = %sid, method = %method, "refused");
    warn!(%step_id, "refused");
    warn!(key = %refused.key, "refused");
    warn!(reason = %refusal.detail(), "refused");
    warn!(session_id = %sid, method, "refused");
    warn!(method = logged_method(&method), "refused method");
RS
if [[ "$(agent_text "$trial" | cut -d: -f2 | tr '\n' ' ')" != "1 2 3 4 5 " ]]; then
  echo "[lint] the check no longer sees the text of an agent it must see:" >&2
  agent_text "$trial" >&2
  exit 1
fi
proxy=()
for f in "${files[@]}"; do [[ "$f" == vauban-proxy-mcp/src/* ]] && proxy+=("$f"); done
found="$(agent_text "${proxy[@]}")"
if [[ -n "$found" ]]; then
  printf '%s\n' "$found" | sed -E 's/  +/ /g' >&2
  echo "[lint] the MCP proxy logs a text the agent wrote" >&2
  exit 1
fi

found="$(hits "${files[@]}")"
if [[ -n "$found" ]]; then
  printf '%s\n' "$found" | sed -E 's/  +/ /g' >&2
  echo "[lint] MCP tracing call carries a credential-bearing value" >&2
  exit 1
fi
