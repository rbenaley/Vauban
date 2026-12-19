#!/bin/sh
# Packaging pin for the SQL proxy (vauban-proxy-db, uid 911) and the
# SQL listener ([ssh.database]).
#
# A new service touches the package in seven places. Missing one gives
# a package that installs and a service that does not start, or a
# supervisor that refuses to: the layout of the files is checked at
# launch. This script reads each place.
#
# The shipped configuration keeps the listener off and sets every key,
# so that turning it on is one line. The values are placeholders: all
# interfaces, a reserved example name. Never an address of a real site.
#
# With --live, on FreeBSD after `pkg add`: checks the installed files
# and the account instead of the source tree.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

if [ "${1:-}" = "--live" ]; then
  [ "$(uname -s)" = "FreeBSD" ] || { echo "--live runs on FreeBSD, after pkg add"; exit 1; }
  prefix=/usr/local
  test -x "$prefix/libexec/vauban/vauban-proxy-db" || {
    echo "vauban-proxy-db is not installed in $prefix/libexec/vauban"; exit 1; }
  [ "$(id -u vb-db 2>/dev/null)" = "911" ] || { echo "user vb-db must have uid 911"; exit 1; }
  [ "$(id -g vb-db 2>/dev/null)" = "911" ] || { echo "user vb-db must have gid 911"; exit 1; }
  conf="$prefix/etc/vauban/vauban.conf"
  awk '
    $0 ~ /^\[services\.proxy_db\]/ { in_s=1; next }
    $0 ~ /^\[/ { in_s=0 }
    in_s && $0 ~ /^uid = 911$/ { uid=1 }
    in_s && $0 ~ /^gid = 911$/ { gid=1 }
    END { if (!uid || !gid) { print "installed vauban.conf: proxy_db uid/gid must be 911"; exit 1 } }
  ' "$conf"
  echo "db pkg live ok"
  exit 0
fi

conf="$root/config/vauban.conf"
toml="$root/config/default.toml"
cargo="$root/vauban-proxy-db/Cargo.toml"

# 1. The crate, and its place in the workspace.
test -f "$cargo" || { echo "missing $cargo"; exit 1; }
grep -q 'name = "vauban-proxy-db"' "$cargo" || { echo "$cargo: wrong package name"; exit 1; }
grep -q '"vauban-proxy-db",' "$root/Cargo.toml" || {
  echo "Cargo.toml: vauban-proxy-db is not a workspace member"; exit 1; }

# 2. The service account in vauban.conf.
awk '
  $0 ~ /^\[services\.proxy_db\]/ { in_s=1; seen=1; next }
  $0 ~ /^\[/ { in_s=0 }
  in_s && $0 ~ /^uid = 911$/ { uid=1 }
  in_s && $0 ~ /^gid = 911$/ { gid=1 }
  in_s && $0 == "binary = \"vauban-proxy-db\"" { bin=1 }
  END {
    if (!seen) { print "vauban.conf: [services.proxy_db] missing"; exit 1 }
    if (!uid || !gid) { print "vauban.conf: proxy_db uid/gid must be 911"; exit 1 }
    if (!bin) { print "vauban.conf: proxy_db binary must be vauban-proxy-db"; exit 1 }
  }
' "$conf"

# 3. [ssh.database], off, every key set, loopback targets refused.
for f in "$toml" "$conf"; do
  awk '
    $0 ~ /^\[ssh\.database\]/ { in_s=1; seen=1; next }
    $0 ~ /^\[/ { in_s=0 }
    in_s && $0 ~ /^enabled = false$/ { off=1 }
    in_s && $0 ~ /^enabled = true/ { on=1 }
    in_s && $0 ~ /^bind_addr = "0\.0\.0\.0:2223"$/ { addr=1 }
    in_s && $0 ~ /^advertised_host = "bastion\.example\.com"$/ { host=1 }
    in_s && $0 ~ /^host_key_path = "/ { key=1 }
    in_s && $0 ~ /^max_mandate_minutes = 15$/ { minutes=1 }
    in_s && $0 ~ /^max_transports_per_mandate = 4$/ { transports=1 }
    in_s && $0 ~ /^max_channels_per_transport = 16$/ { channels=1 }
    in_s && $0 ~ /^transport_idle_minutes = 30$/ { idle=1 }
    in_s && $0 == "ca_cert_file = \"\"" { ca=1 }
    in_s && $0 == "allow_loopback_targets = false" { loopback=1 }
    in_s && $0 ~ /^allow_loopback_targets = true/ { loopback_on=1 }
    END {
      if (!seen) { print FILENAME ": [ssh.database] section missing"; exit 1 }
      if (!off || on) { print FILENAME ": [ssh.database] must ship with enabled = false"; exit 1 }
      if (!addr || !host || !key) {
        print FILENAME ": [ssh.database] must set bind_addr (0.0.0.0:2223), advertised_host (bastion.example.com) and host_key_path"; exit 1
      }
      if (!minutes || !transports || !channels || !idle) {
        print FILENAME ": [ssh.database] must ship its four bounds (15, 4, 16, 30)"; exit 1
      }
      if (!ca) { print FILENAME ": [ssh.database] ca_cert_file must ship empty"; exit 1 }
      if (!loopback || loopback_on) {
        print FILENAME ": [ssh.database] allow_loopback_targets must be false"; exit 1
      }
    }
  ' "$f"
done

# The packaged key path is the persistent one, apart from the others.
grep -q '^host_key_path = "/var/lib/vauban/database_host_ed25519"$' "$conf" || {
  echo "vauban.conf: [ssh.database] host_key_path must be /var/lib/vauban/database_host_ed25519"
  exit 1
}

# The port is not the one of another sshd of the bastion.
for f in "$toml" "$conf"; do
  awk '
    $0 ~ /^\[ssh\.sftp\]/ { sec="sftp"; next }
    $0 ~ /^\[ssh\.database\]/ { sec="db"; next }
    $0 ~ /^\[industrial\.iacs_tunnel\]/ { sec="iacs"; next }
    $0 ~ /^\[/ { sec="" }
    sec != "" && $0 ~ /^bind_addr = "/ {
      n = split($0, parts, ":"); port = parts[n]; gsub(/[^0-9]/, "", port); ports[sec] = port
    }
    END {
      if (ports["db"] == "") { print FILENAME ": [ssh.database] bind_addr has no port"; exit 1 }
      if (ports["db"] == ports["sftp"] || ports["db"] == ports["iacs"]) {
        print FILENAME ": [ssh.database] shares its port with another listener"; exit 1
      }
    }
  ' "$f"
done

# The journal of SQL sessions ships on: the listener refuses to start
# without it.
awk '
  $0 ~ /^\[recording\]/ { in_s=1; next }
  $0 ~ /^\[/ { in_s=0 }
  in_s && $0 == "database = true" { ok=1 }
  END { if (!ok) { print "vauban.conf: [recording] database must be true"; exit 1 } }
' "$conf"

# 4. build-pkg.sh: the binary in the three lists.
build="$root/pkg/build-pkg.sh"
[ "$(grep -c '^for _\(bin\|svc\) in .*vauban-proxy-db' "$build")" = "2" ] || {
  echo "build-pkg.sh: vauban-proxy-db must be in the release check and in the install loop"; exit 1; }
grep -q '^libexec/vauban/vauban-proxy-db$' "$build" || {
  echo "build-pkg.sh: vauban-proxy-db missing from the plist"; exit 1; }

# 5. The account: created at install and at upgrade, removed at deinstall,
#    known to the layout helper.
pre="$root/pkg/+PRE_INSTALL"
grep -q '^create_group_if_missing vb-db 911$' "$pre" || { echo "+PRE_INSTALL: group vb-db 911 missing"; exit 1; }
grep -q '^create_user_if_missing vb-db 911 911 vauban-proxy-db$' "$pre" || {
  echo "+PRE_INSTALL: user vb-db 911 missing"; exit 1; }
grep -q '^set_user_gecos vb-db vauban-proxy-db$' "$pre" || { echo "+PRE_INSTALL: GECOS of vb-db missing"; exit 1; }
grep -q 'vb-db' "$root/pkg/+POST_DEINSTALL" || { echo "+POST_DEINSTALL: vb-db is not removed"; exit 1; }
grep -q '^SVC_USERS=".*vb-db.*"$' "$root/pkg/privsep_fs_apply.sh" || {
  echo "privsep_fs_apply.sh: vb-db missing from SVC_USERS"; exit 1; }
# The supervisor keeps the same list and checks the layout against it.
grep -q '^    "vb-db",$' "$root/vauban-supervisor/src/privsep_fs.rs" || {
  echo "vauban-supervisor/src/privsep_fs.rs: vb-db missing from SVC_USERS"; exit 1; }

# 6. The layout: the CA bundle belongs to root, and vb-db is named in
#    no access entry. Its journal is a descriptor the supervisor leases.
layout="$root/pkg/privsep_fs_layout.list"
grep -q '^file ${PREFIX}/etc/vauban/certs/database_ca.pem root wheel 0600 - - none if_exists$' "$layout" || {
  echo "privsep_fs_layout.list: the database_ca.pem line is missing or changed"; exit 1; }
if grep -v '^#' "$layout" | grep -q 'vb-db'; then
  echo "privsep_fs_layout.list: vb-db must hold no access entry"; exit 1
fi

# 7. The manifest says what the package now does.
grep -q 'SQL access for native clients' "$root/pkg/+MANIFEST" || {
  echo "+MANIFEST: the SQL access line is missing"; exit 1; }

echo "db pkg pin ok"
