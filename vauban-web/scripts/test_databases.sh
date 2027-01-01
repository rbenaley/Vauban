#!/usr/bin/env bash
# The test databases, one URL per line.
#
# The first is the one every test uses by default: DATABASE_URL, else the URL
# of config/testing.toml. The next ones, vauban_test_1 to vauban_test_4, are
# copies of it made by `just create-test-databases`, for the suites that
# `just test` splits. One is listed only when it answers and when the server
# takes 100 connections for each database, the first included: a run may open
# up to 95 of them.
set -euo pipefail

base="${DATABASE_URL:-postgresql://vauban_test:vauban_test@localhost/vauban_test}"
printf '%s\n' "${base}"

# Any other name, or options after it: that database alone.
[[ "${base}" =~ /vauban_test$ ]] || exit 0
command -v psql >/dev/null 2>&1 || exit 0

export PGCONNECT_TIMEOUT=3
max="$(psql "${base}" -XAtc 'SHOW max_connections' 2>/dev/null)" || exit 0
[[ "${max}" =~ ^[0-9]+$ ]] || exit 0
for n in 1 2 3 4; do
    psql "${base}_${n}" -XAtc 'SELECT 1' >/dev/null 2>&1 || break
    if ((max < 100 * (n + 1))); then
        echo "max_connections is ${max}, 500 is needed for four processes: restart" \
            "PostgreSQL if \`just create-test-databases\` has run." >&2
        break
    fi
    printf '%s\n' "${base}_${n}"
done
