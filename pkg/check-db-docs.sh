#!/bin/sh
# Drift pin for the documentation of SQL access (vauban-proxy-db).
#
# A service that exists in the code and not in the inventories of the
# documentation is found by a reader the day it matters. This script
# ties the documents to what the code and the package say:
#
# - the README names the crate and links the latest revision of the
#   architecture document (latest-doc.sh) and the user guide, and
#   those files exist;
# - the three documents of SQL access link each other and the
#   decision record;
# - every service the supervisor can start is named in the README and
#   every one that has IPC peers in the IPC runbook, so that a count
#   written in prose cannot leave one out;
# - the peer count the runbook states for vauban-access is the one
#   the code refuses to start without;
# - every key of the shipped [ssh.database] is explained in the guide.
#
# It reads files only.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

fail() { echo "db docs: $*"; exit 1; }

readme="$root/README.md"
# The latest revision, which README.md must link.
arch_file=$(sh "$root/pkg/latest-doc.sh" Vauban_DB_Architecture_EN) || fail "no usable revision of Vauban_DB_Architecture_EN"
arch="docs/technical/$arch_file"
guide="docs/user/Vauban_DB_User_Guide_EN.md"
runbook="docs/runbooks/db_mandate_smoke_test.md"
adr="docs/adr/012-db-mandate.md"
ipc="$root/docs/runbooks/ipc_topology_debugging.md"

# 1. The documents exist.
for f in "$arch" "$guide" "$runbook" "$adr"; do
  test -f "$root/$f" || fail "missing $f"
done

# 2. The README names the crate and links the user guide.
grep -q 'vauban-proxy-db/' "$readme" || fail "README.md: vauban-proxy-db/ is not in the project structure"
grep -qF "$guide" "$readme" || fail "README.md: no link to $guide"

# 3. The three documents link each other and the decision record.
grep -qF 'Vauban_DB_User_Guide_EN.md' "$root/$arch" || fail "$arch: no link to the user guide"
grep -qF 'db_mandate_smoke_test.md' "$root/$arch" || fail "$arch: no link to the runbook"
grep -qF '012-db-mandate.md' "$root/$arch" || fail "$arch: no link to ADR 012"
grep -qF "$arch_file" "$root/$guide" || fail "$guide: no link to $arch_file"
grep -qF 'db_mandate_smoke_test.md' "$root/$guide" || fail "$guide: no link to the runbook"
grep -qF "$arch_file" "$root/$runbook" || fail "$runbook: no link to $arch_file"
grep -qF 'Vauban_DB_User_Guide_EN.md' "$root/$runbook" || fail "$runbook: no link to the user guide"
grep -qF '012-db-mandate.md' "$root/docs/adr/README.md" || fail "docs/adr/README.md: ADR 012 is not listed"

# 4. Every service of the supervisor's start-up order is named in the
#    README and in the IPC runbook.
order=$(awk '
  /pub fn startup_order/ { in_f=1 }
  in_f && /^[[:space:]]*"[a-z_]+",/ { gsub(/[[:space:]",]/, "", $1); print $1 }
  in_f && /^    }/ { exit }
' "$root/vauban-supervisor/src/config.rs")
[ -n "$order" ] || fail "could not read startup_order from vauban-supervisor/src/config.rs"
count=0
for key in $order; do
  count=$((count + 1))
  crate="vauban-$(echo "$key" | tr '_' '-')"
  grep -q "$crate" "$readme" || fail "README.md does not name $crate"
  case "$key" in
    access | vault | audit | mailer) ;;
    *) grep -q "$key" "$ipc" || fail "docs/runbooks/ipc_topology_debugging.md does not name $key" ;;
  esac
done
grep -q "up to $count" "$readme" || fail "README.md: the number of supervised services must read \"up to $count\""

# 5. The peer count the runbook states for vauban-access is the one
#    the code refuses to start without.
peers=$(sed -n 's/^ *const EXPECTED_PEER_COUNT: usize = \([0-9]*\);.*/\1/p' "$root/vauban-access/src/main.rs")
[ -n "$peers" ] || fail "could not read EXPECTED_PEER_COUNT from vauban-access/src/main.rs"
grep -q "peer_count != $peers" "$ipc" || fail "docs/runbooks/ipc_topology_debugging.md: vauban-access must be said to expect $peers peers"
grep -q "expected $peers incoming peers" "$ipc" || fail "docs/runbooks/ipc_topology_debugging.md: the TOPOLOGY mismatch message must read $peers"

# 6. The configuration section the guide documents is the shipped one.
for key in enabled bind_addr advertised_host host_key_path max_mandate_minutes \
  max_transports_per_mandate max_channels_per_transport transport_idle_minutes \
  ca_cert_file allow_loopback_targets; do
  awk -v key="$key" '
    $0 ~ /^\[ssh\.database\]/ { in_s=1; next }
    $0 ~ /^\[/ { in_s=0 }
    in_s && $0 ~ "^" key " = " { found=1 }
    END { exit found ? 0 : 1 }
  ' "$root/config/vauban.conf" || fail "config/vauban.conf: [ssh.database] has no $key"
  grep -q "\`$key\`" "$root/$guide" || fail "$guide does not explain $key"
done

echo "db docs ok"
