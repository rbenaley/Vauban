#!/bin/sh
# Packaging pin for the MCP leaf (uid 910, loopback targets refused).
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
conf="$root/config/vauban.conf"
toml="$root/config/default.toml"
cargo="$root/vauban-proxy-mcp/Cargo.toml"

test -f "$cargo" || { echo "missing $cargo"; exit 1; }
grep -q 'name = "vauban-proxy-mcp"' "$cargo"

awk '
  $0 ~ /^\[services\.proxy_mcp\]/ { in_s=1; next }
  $0 ~ /^\[/ { in_s=0 }
  in_s && $0 ~ /^uid = 910$/ { uid=1 }
  in_s && $0 ~ /^gid = 910$/ { gid=1 }
  END { if (!uid || !gid) { print "proxy_mcp uid/gid must be 910"; exit 1 } }
' "$conf"

# The key of the same name exists in other sections ([ssh.database],
# [industrial.iacs_tunnel]): read the one of [mcp], so that another
# section cannot stand in for it.
for f in "$toml" "$conf"; do
  awk '
    $0 ~ /^\[mcp\]/ { in_m=1; next }
    $0 ~ /^\[/ { in_m=0 }
    in_m && $0 == "allow_loopback_targets = false" { ok=1 }
    in_m && $0 ~ /^allow_loopback_targets = true/ { bad=1 }
    END { if (!ok || bad) { print "[mcp] allow_loopback_targets must be false"; exit 1 } }
  ' "$f"
done
grep -q 'require_seal = true' "$toml"
grep -q 'require_seal = true' "$conf"
awk '
  $0 ~ /^\[mcp\]/ { in_m=1; next }
  $0 ~ /^\[/ { in_m=0 }
  in_m && $0 ~ /bind_addr/ { found=1 }
  END { if (found) { print "vauban.conf [mcp] must not keep bind_addr"; exit 1 } }
' "$conf"
for f in "$toml" "$conf"; do
  for key in relay_timeout_seconds max_tunnels max_tunnels_per_ip tunnel_idle_seconds tunnel_max_seconds max_recording_bytes; do
    awk -v key="$key" '
      $0 ~ /^\[mcp\]/ { in_m=1; next }
      $0 ~ /^\[/ { in_m=0 }
      in_m && $1 == key { found=1 }
      END { if (!found) { print "[mcp] must set " key; exit 1 } }
    ' "$f"
  done
done
echo "mcp pkg pin ok"
