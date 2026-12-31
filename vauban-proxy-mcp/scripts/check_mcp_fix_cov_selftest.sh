#!/usr/bin/env bash
# Self-test of the stale-exception rule of mcp_fix_cov.sh (MCP Arch §13.2).
#
# Runs the real gate (MCP_FIX_COV_SKIP_RUN=1: no cargo) inside a throwaway
# git repository with one changed file, a hand-written lcov and an
# exception list, and checks that:
#   - a valid exception (an uncovered changed line) passes;
#   - a numbered exception on a covered line fails as "(covered)", unless
#     its reason holds `[race:<text>]` (only a race reaches that line) and
#     the line still holds <text>; a `[race]` without its text is refused,
#     and one whose line no longer holds the text is stale;
#   - a numbered exception on a line with no counter fails as
#     "(not instrumented)", and so does one inside the test module;
#   - a substring exception matching no uncovered line fails;
#   - an uncovered changed line without exception fails;
#   - a file with functions that the report does not name fails, here and in
#     the ratchet of the whole feature (mcp_cov.sh);
#   - a new file git does not know yet is checked like a changed one;
#   - a line the compiler counts apart (mcp_cov_counting.py) is left out only
#     when the code it hangs on ran.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
gate="$here/mcp_fix_cov.sh"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
work="$(pwd -P)"
git init -q .
git config user.email selftest@example.invalid
git config user.name selftest
mkdir -p shared/src vauban-proxy-mcp/scripts target/llvm-cov
cp "$gate" vauban-proxy-mcp/scripts/mcp_fix_cov.sh
cp "$here/mcp_cov_counting.py" vauban-proxy-mcp/scripts/

cat > shared/src/demo.rs <<'RS'
pub fn a() -> u8 {
    1
}
RS
git add -A && git commit -q -m base
base="$(git rev-parse HEAD)"
# Lines 4-9 are new: 5 and 6 covered, 7 not (the excepted one), 8 has no
# counter; the test module starts at line 11.
cat > shared/src/demo.rs <<'RS'
pub fn a() -> u8 {
    1
}
pub fn b(x: u8) -> u8 {
    let y = x + 1; // covered_marker
    if y > 3 {
        return 0; // sandbox_only
    }
    y
}
#[cfg(test)]
mod tests {
    #[test]
    fn t() {}
}
RS

cat > target/llvm-cov/mcp-fixes.lcov <<LCOV
SF:$work/shared/src/demo.rs
DA:1,1
DA:2,1
DA:4,1
DA:5,1
DA:6,1
DA:7,0
DA:9,1
DA:14,1
end_of_record
LCOV

run() {
  printf '%s\n' "$@" > vauban-proxy-mcp/scripts/mcp_fix_cov_exceptions.txt
  MCP_FIX_COV_SKIP_RUN=1 MCP_FIX_BASE="$base" MCP_FIX_UPSTREAM= \
    bash vauban-proxy-mcp/scripts/mcp_fix_cov.sh 2>&1
}

failures=0
expect() { # expect <pass|fail> <needle or -> <exception lines...>
  local want="$1" needle="$2"
  shift 2
  local out rc=0
  out="$(run "$@")" || rc=$?
  if [[ "$want" == pass && $rc -ne 0 ]] || [[ "$want" == fail && $rc -eq 0 ]]; then
    echo "SELFTEST FAIL: expected $want for [$*], exit $rc"
    echo "$out" | sed 's/^/    /'
    failures=$((failures + 1))
    return
  fi
  if [[ "$needle" != - ]] && ! grep -qF -- "$needle" <<<"$out"; then
    echo "SELFTEST FAIL: [$*] output lacks: $needle"
    echo "$out" | sed 's/^/    /'
    failures=$((failures + 1))
  fi
}

expect pass - "shared/src/demo.rs:7  # sandbox only"
# A changed file with functions that the report does not name: not 100 %.
mv target/llvm-cov/mcp-fixes.lcov kept.lcov
: > target/llvm-cov/mcp-fixes.lcov
expect fail "FAIL shared/src/demo.rs: not in the coverage report" "shared/src/demo.rs:7  # sandbox only"
mv kept.lcov target/llvm-cov/mcp-fixes.lcov
# A new file git does not know yet is a changed one.
printf 'pub fn c() -> u8 {\n    3\n}\n' > shared/src/fresh.rs
expect fail "FAIL shared/src/fresh.rs: not in the coverage report" "shared/src/demo.rs:7  # sandbox only"
rm shared/src/fresh.rs
# A trait whose functions have no body has nothing to measure.
printf 'pub trait T {\n    async fn a(\n        &self,\n        b: [u8; 2],\n    ) -> u8;\n}\n' > shared/src/fresh.rs
expect pass - "shared/src/demo.rs:7  # sandbox only"
rm shared/src/fresh.rs
# The ratchet of the whole feature says so too, and passes a named one.
ratchet() {
  sed -e '/^MCP_FILES=(/,/^)/c\
MCP_FILES=(shared/src/demo.rs)' "$here/mcp_cov.sh" > vauban-proxy-mcp/scripts/mcp_cov.sh
  echo "shared/src/demo.rs 50.00" > vauban-proxy-mcp/scripts/mcp_cov_baseline.txt
  : > vauban-proxy-mcp/scripts/mcp_fix_cov_exceptions.txt
  MCP_COV_SKIP_RUN=1 bash vauban-proxy-mcp/scripts/mcp_cov.sh 2>&1
}
: > target/llvm-cov/mcp.lcov
if out="$(ratchet)" || ! grep -qF "not in the coverage report: shared/src/demo.rs" <<<"$out"; then
  echo "SELFTEST FAIL: a file the report does not name passes the ratchet: $out"
  failures=$((failures + 1))
fi
cp target/llvm-cov/mcp-fixes.lcov target/llvm-cov/mcp.lcov
if ! out="$(ratchet)"; then
  echo "SELFTEST FAIL: a measured file fails the ratchet: $out"
  failures=$((failures + 1))
fi
expect pass - "shared/src/demo.rs:~sandbox_only  # sandbox only"
expect fail "uncovered: 7"
expect fail "STALE exception shared/src/demo.rs:5 (covered)" \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:5  # stale"
expect fail "STALE exception shared/src/demo.rs:8 (not instrumented)" \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:8  # stale"
# A numbered line only a race reaches is not stale when a run covers it,
# but still stale when it has no counter.
expect pass - \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:5  # [race:let y = x + 1;] covered by chance"
expect fail "STALE exception shared/src/demo.rs:8 (not instrumented)" \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:8  # [race:}] no counter"
# The code moved under the number: the line no longer holds the text.
expect fail "STALE exception shared/src/demo.rs:5 (no longer holds: return 0;)" \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:5  # [race:return 0;] drifted"
# A race marker must name the text of its line.
expect fail "STALE exception shared/src/demo.rs:5 ([race] without the text its line must hold)" \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:5  # [race] covered by chance"
expect fail "STALE exception shared/src/demo.rs:14 (not instrumented)" \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:14  # in the test module"
expect fail "STALE exception shared/src/demo.rs:~covered_marker (matches no uncovered line)" \
  "shared/src/demo.rs:7  # ok" "shared/src/demo.rs:~covered_marker  # stale"

# Lines counted apart: left out beside code that ran, asked for elsewhere.
PYTHONPATH="$here" PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY' || failures=$((failures + 1))
from mcp_cov_counting import counted_apart

SRC = """if ok {
    ran();
}
let a = call()
    .map_err(|e| format!("a: {e}"))?;
let g = lock.lock().unwrap_or_else(|e| e.into_inner());
    .unwrap_or_else(|e| e.into_inner());
warn!(
    session_id = %id,
    "said"
);
.ok_or_else(|| "none")?;
.unwrap_or_else(|| fallback());
return refused();
.map_err(|e| {
Err(e) => return stop(e),
""".splitlines()


def apart(n, above):
    return counted_apart(SRC, n, {8: above, n - 1: above, n: 0})


left_out = [3, 5, 7, 9, 10]
asked = [2, 6, 12, 13, 14, 15, 16]
bad = [n for n in left_out if not apart(n, 1)]
bad += [n for n in left_out if apart(n, 0)]  # a block that never ran
bad += [n for n in asked if apart(n, 1)]

# The arm after a log arm is a statement of its own: the log is closed.
ARMS = """match sent {
    Err(e) => warn!(
        error = %e,
        "said :("
    ),
    Ok(None) => refuse(x),
    Ok(Some(v)) => keep(v),
}
""".splitlines()
inside = {2: 1, 3: 0, 4: 0, 5: 0, 6: 0, 7: 0}
bad += [f"arm {n}" for n in (3, 4, 5) if not counted_apart(ARMS, n, inside)]
bad += [f"arm {n}" for n in (6, 7) if counted_apart(ARMS, n, inside)]
if bad:
    raise SystemExit(f"SELFTEST FAIL: counted_apart is wrong on lines {bad}")
PY

if [[ $failures -ne 0 ]]; then
  echo "[check] mcp_fix_cov self-test: $failures failure(s)"
  exit 1
fi
echo "[check] mcp_fix_cov self-test OK"
