#!/bin/sh
# Drift pin for the documentation of live session monitoring.
#
# The feature is a permission, a configuration section, a set of stable
# causes and four documents. A key or a cause that exists in the code
# and not in the documents is found by an operator the day a view is
# refused. This script ties the documents to what the code and the
# package ship:
#
# - the four documents exist, link each other, and the README links
#   the architecture document and the user guide;
# - the decision record is listed in the index;
# - the shipped policy grants sessions:observe to staff and not to
#   plain users, and the guide tells a site with its own policy which
#   line to add;
# - every configuration file carries [live_observation] with every
#   key, switched on, and every key is explained in the guide and
#   listed in the architecture document;
# - every cause the code can give for the end or the refusal of a view
#   is in the architecture document;
# - the four audit events are named in the architecture document and
#   in the guide.
#
# It reads files only.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

fail() { echo "live observation docs: $*"; exit 1; }

readme="$root/README.md"
arch="docs/technical/Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md"
guide="docs/user/Vauban_Live_Session_Monitoring_User_Guide_EN.md"
runbook="docs/runbooks/live_session_monitoring_smoke_test.md"
adr="docs/adr/014-live-session-monitoring.md"
policy="$root/config/access/default_policy.csv"
cause="$root/vauban-web/src/services/live_observation/cause.rs"

# 1. The documents exist.
for f in "$arch" "$guide" "$runbook" "$adr"; do
  test -f "$root/$f" || fail "missing $f"
done

# 2. The README links the two entry documents.
grep -qF "$arch" "$readme" || fail "README.md: no link to $arch"
grep -qF "$guide" "$readme" || fail "README.md: no link to $guide"

# 3. The documents link each other and the decision record.
grep -qF 'Vauban_Live_Session_Monitoring_User_Guide_EN.md' "$root/$arch" || fail "$arch: no link to the user guide"
grep -qF 'live_session_monitoring_smoke_test.md' "$root/$arch" || fail "$arch: no link to the runbook"
grep -qF '014-live-session-monitoring.md' "$root/$arch" || fail "$arch: no link to ADR 014"
grep -qF 'Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md' "$root/$guide" || fail "$guide: no link to the architecture"
grep -qF 'live_session_monitoring_smoke_test.md' "$root/$guide" || fail "$guide: no link to the runbook"
grep -qF 'Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md' "$root/$runbook" || fail "$runbook: no link to the architecture"
grep -qF 'Vauban_Live_Session_Monitoring_User_Guide_EN.md' "$root/$runbook" || fail "$runbook: no link to the user guide"
grep -qF 'Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md' "$root/$adr" || fail "$adr: no link to the architecture"
grep -qF '014-live-session-monitoring.md' "$root/docs/adr/README.md" || fail "docs/adr/README.md: ADR 014 is not listed"

# 4. The shipped policy grants the permission to staff only, and the
#    guide gives the line a site with its own policy must add.
grep -qx 'p, role:staff, sessions, observe' "$policy" || fail "config/access/default_policy.csv: role:staff does not hold sessions:observe"
if grep -q '^p, role:user, sessions, observe' "$policy"; then
  fail "config/access/default_policy.csv: role:user must not hold sessions:observe"
fi
grep -qF 'p, role:staff, sessions, observe' "$root/$guide" || fail "$guide does not give the policy line to add"

# 5. The configuration section the documents describe is the one of
#    every configuration file, and it is switched on in each.
section_has() {
  awk -v line="$2" '
    $0 ~ /^\[live_observation\]/ { in_s=1; next }
    $0 ~ /^\[/ { in_s=0 }
    in_s && index($0, line) == 1 { found=1 }
    END { exit found ? 0 : 1 }
  ' "$root/config/$1"
}
confs="vauban.conf default.toml development.toml testing.toml"
for conf in $confs; do
  section_has "$conf" 'enabled = true' || fail "config/$conf: [live_observation] must carry enabled = true"
done
keys=$(sed -n 's/^        ("\([a-z_]*\)", [0-9_]*, [0-9_]*),$/\1/p' "$root/vauban-web/src/config.rs")
[ -n "$keys" ] || fail "could not read the bounded keys of [live_observation] from vauban-web/src/config.rs"
for key in enabled $keys; do
  for conf in $confs; do
    section_has "$conf" "$key = " || fail "config/$conf: [live_observation] has no $key"
  done
  grep -q "\`$key\`" "$root/$guide" || fail "$guide does not explain $key"
  grep -q "\`$key\`" "$root/$arch" || fail "$arch does not list $key"
done

# 6. Every cause the code can give is in the architecture document.
causes=$(sed -n 's/^ *EndCause::[A-Za-z]* => "\([a-z_]*\)",$/\1/p' "$cause")
[ -n "$causes" ] || fail "could not read the causes from vauban-web/src/services/live_observation/cause.rs"
for c in $causes; do
  grep -q "\`$c\`" "$root/$arch" || fail "$arch does not list the cause $c"
done

# 7. The four audit events are named where an auditor looks for them.
for event in SessionObservationStarted SessionObservationStopped \
  SessionObservationRevoked SessionObservationDenied; do
  grep -q "$event" "$root/shared/src/messages.rs" || fail "shared/src/messages.rs has no $event"
  grep -q "$event" "$root/$arch" || fail "$arch does not name $event"
  grep -q "$event" "$root/$guide" || fail "$guide does not name $event"
done

echo "live observation docs ok"
