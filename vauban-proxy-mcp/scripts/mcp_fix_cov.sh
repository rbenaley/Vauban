#!/usr/bin/env bash
# Coverage gate for the MCP security fixes (MCP Arch §13.1).
#
#   1. FULL_FILES: every executable non-test line must be hit (100 %).
#   2. Every other .rs file changed since $MCP_FIX_BASE in the covered crates:
#      every changed executable line must be hit (diff coverage).
#
# Lines that cannot run under `cargo test` (sandboxed main loops, FreeBSD-only
# paths) are listed in vauban-proxy-mcp/scripts/mcp_fix_cov_exceptions.txt as
# `path:line  # reason` or `path:~substring  # reason` (every line containing
# the substring).
# Test modules (from the first `#[cfg(test)]` + `mod`, `pub mod` or
# `pub(crate) mod` pair to EOF) are ignored.
# A stale exception fails the gate: a numbered line that is covered or not
# instrumented, or a substring that matches no uncovered line, in a file
# this gate checks. A numbered line only a race reaches is written
# `path:line  # [race:<text>] reason`, where <text> must be found on that
# line: it is not stale when a run happens to cover it, but it is stale as
# soon as the line no longer holds <text> (the code moved under the number).
# A `[race]` marker without its text is refused.
# A file with functions that the report does not name fails: nothing ran it
# with coverage, and its 0 lines are no 100 %.
# Lines the compiler counts apart from the code they hang on are left out and
# their number is printed (mcp_cov_counting.py says which and why).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

# The trunk by default: a base that is too recent would check almost nothing.
base="${MCP_FIX_BASE:-$(git merge-base HEAD main 2>/dev/null || git merge-base HEAD origin/main)}"
# Lines identical to the trunk came from merging it, not from this branch:
# a changed line counts only if it also differs from $MCP_FIX_UPSTREAM.
# Set MCP_FIX_UPSTREAM= (empty) to measure against $base alone.
upstream="${MCP_FIX_UPSTREAM-$(git rev-parse --verify -q main 2>/dev/null || true)}"
lcov="target/llvm-cov/mcp-fixes.lcov"
exceptions="vauban-proxy-mcp/scripts/mcp_fix_cov_exceptions.txt"

# Each fix appends the modules it owns.
FULL_FILES=(
  vauban-vault/src/authz.rs
  vauban-access/src/peer_authz.rs
  shared/src/json_redact.rs
  vauban-proxy-mcp/src/upstream_http.rs
  vauban-proxy-mcp/src/audit.rs
  shared/src/mcp_tool_fingerprint.rs
  vauban-proxy-mcp/src/tool_drift.rs
  vauban-proxy-mcp/src/agent_view.rs
  vauban-web/src/services/mcp_tool_drift.rs
  shared/src/session_token/replay_cache.rs
)

export DATABASE_URL="${DATABASE_URL:-postgresql://vauban_test:vauban_test@localhost/vauban_test}"

if [[ "${MCP_FIX_COV_SKIP_RUN:-0}" != "1" ]]; then
  cargo llvm-cov clean --workspace
  # Single-threaded like `just test`: the DB-backed suites share one schema.
  cargo llvm-cov --no-report -p shared --features json-redact,json-schema,mcp-mandate,session-token,access-guard,vault-bound -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-vault -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-access -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-proxy-mcp -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-supervisor -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-mcp -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-audit -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-web-evidence -- --test-threads=1
  cargo llvm-cov --no-report -p vauban-web --lib --bins -- --test-threads=1
  # Besides the MCP suites: the JIT revoke cascade and duration clamp end
  # suspended MCP sessions, cutting events end live sessions of every
  # protocol, and API key revocation and group member removal call the
  # cutting seams. Access requests and their cancel send the escaped
  # reload signals that MCP shares with JIT. The web user delete and the
  # API rule update and delete now pass the cut's author (decided_by) on
  # their non-MCP paths too. A termination keeps the journal a SQL
  # connection named (the merged termination transaction).
  cargo llvm-cov --no-report -p vauban-web --test integration_tests -- --test-threads=1 \
    mcp jit_grant_revocation jit_revocation_pins cutting_events test_revoke_api_key delete_confirm_flow \
    test_cancel_own_pending_request an_access_request_can_be_filed_for_an_iacs_asset \
    test_user_delete_soft_deletes test_api_update_access_rule_success test_api_delete_access_rule_success \
    terminating_a_recorded_sql_session_keeps_its_named_journal
  mkdir -p "$(dirname "$lcov")"
  cargo llvm-cov report --lcov --output-path "$lcov"
fi

sources=(shared/src vauban-vault/src vauban-access/src vauban-proxy-mcp/src vauban-web/src
  vauban-supervisor/src vauban-mcp/src vauban-audit/src vauban-web-evidence/src)
# A new file git does not know yet is changed too, every line of it.
changed="$({ git diff --name-only "$base" -- "${sources[@]}"
  git ls-files --others --exclude-standard -- "${sources[@]}"; } | grep '\.rs$' | sort -u || true)"

export PYTHONPATH="$root/vauban-proxy-mcp/scripts" PYTHONDONTWRITEBYTECODE=1
python3 - "$lcov" "$base" "$exceptions" "${FULL_FILES[*]}" "$changed" "$upstream" <<'PY'
import os, re, subprocess, sys
from mcp_cov_counting import counted_apart, never_measured

lcov_path, base, exc_path, full_raw, changed_raw, upstream = sys.argv[1:7]
root = os.getcwd()
full = [f for f in full_raw.split() if f]
changed = [f for f in changed_raw.split() if f and f not in full]

hits = {}
cur = None
for line in open(lcov_path, encoding="utf-8"):
    line = line.strip()
    if line.startswith("SF:"):
        p = os.path.relpath(line[3:], root)
        cur = hits.setdefault(p, {})
    elif line.startswith("DA:") and cur is not None:
        n, c = line[3:].split(",")[:2]
        n, c = int(n), int(c)
        cur[n] = max(cur.get(n, 0), c)

exc = set()
exc_text = []
# Numbered lines only a race reaches (`[race:<text>]`), with the text that
# must be on the line: a run that happens to cover one does not make it
# stale, a line that no longer holds the text does.
exc_race = {}
malformed = []
if os.path.exists(exc_path):
    for raw in open(exc_path, encoding="utf-8"):
        entry, _, reason = raw.partition("  #")
        raw = entry.strip()
        if not raw or raw.startswith("#"):
            continue
        p, rest = raw.split(":", 1)
        if rest.startswith("~"):
            exc_text.append((p, rest[1:]))
        else:
            exc.add((p, int(rest)))
            m = re.search(r"\[race:([^\]]+)\]", reason)
            if m:
                exc_race[(p, int(rest))] = m.group(1).strip()
            elif "[race" in reason:
                malformed.append(f"{p}:{rest} ([race] without the text its line must hold)")

def excluded(path, n, src_lines):
    if (path, n) in exc:
        return True
    text = src_lines[n - 1] if 0 < n <= len(src_lines) else ""
    return any(p == path and needle in text for p, needle in exc_text)

def test_cutoff(path):
    lines = open(path, encoding="utf-8").read().splitlines()
    for i, l in enumerate(lines):
        if l.strip().startswith("#[cfg(test)]"):
            j = i + 1
            while j < len(lines) and lines[j].strip().startswith("#["):
                j += 1
            nxt = lines[j].strip() if j < len(lines) else ""
            if re.match(r"(pub(\(\w+\))? )?mod ", nxt) and nxt.endswith("{"):
                return i + 1
    return len(lines) + 1

def test_only(path):
    return re.search(r"([_/]tests?\.rs|/test_upstream\.rs|/tests/.*\.rs)$", path) is not None

def diff_lines(ref, path):
    known = subprocess.run(["git", "ls-files", "--error-unmatch", "--", path],
                           capture_output=True, check=False).returncode == 0
    if not known:
        return set(range(1, sum(1 for _ in open(path, encoding="utf-8")) + 1))
    out = subprocess.run(["git", "diff", "-U0", ref, "--", path],
                         capture_output=True, text=True, check=True).stdout
    nums = set()
    for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", out, re.M):
        start, count = int(m.group(1)), int(m.group(2) or "1")
        nums.update(range(start, start + count))
    return nums

def changed_lines(path):
    nums = diff_lines(base, path)
    if upstream:
        nums &= diff_lines(upstream, path)
    return nums

fail = False
apart = 0
def check(path, wanted):
    global fail, apart
    if not os.path.exists(path):
        print(f"skip   {path} (not present yet)")
        return
    cutoff = test_cutoff(path)
    src_lines = open(path, encoding="utf-8").read().splitlines()
    da = hits.get(path, {})
    if never_measured(da, src_lines, cutoff):
        print(f"FAIL {path}: not in the coverage report")
        fail = True
        return
    lines = [n for n in sorted(da) if n < cutoff and (wanted is None or n in wanted)
             and not excluded(path, n, src_lines)]
    hang = {n for n in lines if counted_apart(src_lines, n, da)}
    apart += len(hang)
    lines = [n for n in lines if n not in hang]
    missed = [n for n in lines if da[n] == 0]
    total = len(lines)
    pct = 100.0 if total == 0 else 100.0 * (total - len(missed)) / total
    tag = "full" if wanted is None else "diff"
    status = "ok  " if not missed else "FAIL"
    print(f"{status} {tag} {pct:6.2f}% {path} ({total} lines)")
    if missed:
        fail = True
        print("       uncovered: " + ", ".join(map(str, missed[:60])))

checked = []
for f in full:
    check(f, None)
    checked.append(f)
for f in changed:
    if not test_only(f):
        check(f, changed_lines(f))
        checked.append(f)

def stale_exceptions():
    out = []
    for path in sorted(set(checked)):
        if path not in hits or not os.path.exists(path):
            continue
        da = hits[path]
        cutoff = test_cutoff(path)
        src_lines = open(path, encoding="utf-8").read().splitlines()
        for p, n in sorted(exc):
            if p != path:
                continue
            if n >= cutoff or n not in da:
                out.append(f"{path}:{n} (not instrumented)")
            elif da[n] > 0 and (p, n) not in exc_race:
                out.append(f"{path}:{n} (covered)")
        for p, needle in exc_text:
            if p != path:
                continue
            if not any(da.get(n, 1) == 0 and needle in src_lines[n - 1]
                       for n in range(1, min(cutoff, len(src_lines) + 1))):
                out.append(f"{path}:~{needle} (matches no uncovered line)")
    # A race-only line must still hold its text, checked or not.
    for (p, n), needle in sorted(exc_race.items()):
        if not os.path.exists(p):
            continue
        src_lines = open(p, encoding="utf-8").read().splitlines()
        text = src_lines[n - 1] if 0 < n <= len(src_lines) else ""
        if needle not in text:
            out.append(f"{p}:{n} (no longer holds: {needle})")
    return out + malformed

print(f"{apart} lines counted apart by the compiler, not asked for")
stale = stale_exceptions()
for s in stale:
    print(f"STALE exception {s}")
sys.exit(1 if fail or stale else 0)
PY
