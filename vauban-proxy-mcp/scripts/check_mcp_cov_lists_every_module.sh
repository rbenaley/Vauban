#!/usr/bin/env bash
# Every MCP module is under the coverage ratchet (MCP Arch §13.1): a file
# missing from MCP_FILES of mcp_cov.sh loses its tests without a word.
#
# An MCP module is any production file of vauban-proxy-mcp/src and
# vauban-mcp/src, and any mcp*.rs of the other crates. Each needs its floor in
# mcp_cov_baseline.txt too. A file listed that no longer exists fails as well.
set -euo pipefail
cd "$(dirname "$0")/../.."

listed="$(sed -n '/^MCP_FILES=(/,/^)/p' vauban-proxy-mcp/scripts/mcp_cov.sh | sed -n 's/^  \(.*\.rs\)$/\1/p' | sort)"
floors="$(sed -n 's/^\([^#].*\.rs\) .*/\1/p' vauban-proxy-mcp/scripts/mcp_cov_baseline.txt | sort)"
modules="$(find shared/src vauban-*/src -name '*.rs' |
  grep -E '^(vauban-proxy-mcp|vauban-mcp)/src/|/mcp[^/]*\.rs$' |
  grep -vE '(_tests?|/test_(upstream|support))\.rs$' | sort)"

fail=0
say() { while IFS= read -r f; do [[ -z "$f" ]] || { echo "FAIL $1: $f"; fail=1; }; done; }
say "not under the coverage ratchet" < <(comm -23 <(echo "$modules") <(echo "$listed"))
say "listed without a floor" < <(comm -23 <(echo "$listed") <(echo "$floors"))
while IFS= read -r f; do
  [[ -f "$f" ]] || { echo "FAIL listed but gone: $f"; fail=1; }
done <<<"$listed"
[[ -n "$listed" && -n "$modules" ]] || { echo "FAIL nothing read"; fail=1; }
[[ $fail == 0 ]] && echo "OK every MCP module is under the coverage ratchet"
exit $fail
