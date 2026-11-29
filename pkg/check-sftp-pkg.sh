#!/bin/sh
# Packaging pin for the SFTP listener ([ssh.sftp]).
#
# The shipped configuration keeps the listener off, documents every key,
# and never carries an address of a real site.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
conf="$root/config/vauban.conf"
toml="$root/config/default.toml"

for f in "$toml" "$conf"; do
  awk '
    $0 ~ /^\[ssh\.sftp\]/ { in_s=1; seen=1; next }
    $0 ~ /^\[/ { in_s=0 }
    in_s && $0 ~ /^enabled = false$/ { off=1 }
    in_s && $0 ~ /^enabled = true/ { on=1 }
    in_s && $0 ~ /^max_mandate_minutes = 15$/ { minutes=1 }
    in_s && $0 ~ /^max_connections_per_mandate = 2$/ { conns=1 }
    in_s && $0 ~ /^bind_addr/ { bound=1 }
    in_s && $0 ~ /^# bind_addr = "192\.0\.2\.[0-9]+:[0-9]+"$/ { example_addr=1 }
    in_s && $0 ~ /^# advertised_host = "[a-z.]*contoso\.com"$/ { example_host=1 }
    in_s && $0 ~ /^# host_key_path = / { example_key=1 }
    END {
      if (!seen)  { print FILENAME ": [ssh.sftp] section missing"; exit 1 }
      if (!off || on) { print FILENAME ": [ssh.sftp] must ship with enabled = false"; exit 1 }
      if (!minutes) { print FILENAME ": [ssh.sftp] max_mandate_minutes must ship as 15"; exit 1 }
      if (!conns) { print FILENAME ": [ssh.sftp] max_connections_per_mandate must ship as 2"; exit 1 }
      if (bound) { print FILENAME ": [ssh.sftp] bind_addr must stay commented while disabled"; exit 1 }
      if (!example_addr || !example_host || !example_key) {
        print FILENAME ": [ssh.sftp] must document bind_addr (192.0.2.0/24), advertised_host (contoso.com) and host_key_path"; exit 1
      }
    }
  ' "$f"
done

# The packaged key path is the persistent one.
grep -q '^# host_key_path = "/var/lib/vauban/sftp_host_ed25519"$' "$conf" || {
  echo "vauban.conf: [ssh.sftp] host_key_path example must be /var/lib/vauban/sftp_host_ed25519"
  exit 1
}

# The listener is served by vauban-proxy-ssh: no service of its own.
if grep -q '^\[services\.proxy_sftp\]' "$conf" "$toml"; then
  echo "there is no proxy_sftp service: the listener lives in vauban-proxy-ssh"
  exit 1
fi
echo "sftp pkg pin ok"
