#!/bin/sh
# The latest revision of a technical document, once checked against
# README.md.
#
# Usage:  latest-doc.sh Vauban_DB_Architecture_EN [<root>]
#         -> Vauban_DB_Architecture_EN(1.0).md
#
# Revisions are named <document>(<major>.<minor>).md in docs/technical/
# and compare as numbers: 1.10 follows 1.9. README.md must link the
# latest one and cite no other. <root> defaults to this repository.
#
# It reads files only.
set -eu

refuse() { echo "latest doc: $*" >&2; exit 1; }

doc="${1-}"
root="${2:-$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)}"
case "$doc" in
  '' | *[!A-Za-z0-9_]*) refuse "not a document name: '$doc'" ;;
esac
readme="$root/README.md"
test -f "$readme" || refuse "missing README.md"

latest=$(
  for f in "$root/docs/technical/$doc"\(*\).md; do
    [ -f "$f" ] || continue
    printf '%s\n' "${f##*/}"
  done | awk -v doc="$doc" '
    {
      rev = substr($0, length(doc) + 2)
      sub(/\)\.md$/, "", rev)
      if (rev !~ /^[0-9]+\.[0-9]+$/) next
      split(rev, n, ".")
      major = n[1] + 0; minor = n[2] + 0
      if (best == "" || major > bmaj || (major == bmaj && minor > bmin)) {
        best = $0; bmaj = major; bmin = minor
      }
    }
    END { print best }
  '
)
[ -n "$latest" ] || refuse "missing docs/technical/$doc(<major>.<minor>).md"

grep -qF -e "](docs/technical/$latest)" -e "](docs/technical/$latest#" "$readme" ||
  refuse "README.md: no link to docs/technical/$latest"

stale=$(grep -oE "$doc\([0-9]+\.[0-9]+\)\.md" "$readme" | grep -vxF "$latest" | sort -u | tr '\n' ' ') || true
[ -z "$stale" ] || refuse "README.md cites superseded ${stale% }; the latest revision is $latest"

printf '%s\n' "$latest"
