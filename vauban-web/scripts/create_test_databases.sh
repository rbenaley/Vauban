#!/usr/bin/env bash
# Make the test databases: vauban_test, which every test uses by default,
# then vauban_test_1 to vauban_test_4, copies of it, so that `just test` runs
# the vauban-web suites in four processes. What is already there is kept.
#
# To run once, as a PostgreSQL superuser. The arguments are the command that
# connects as one (default: `psql`), for example:
#   just create-test-databases sudo -u postgres psql
# No test may run meanwhile: PostgreSQL copies a database nobody uses.
set -euo pipefail

if (($# == 0)); then
    set -- psql
fi
sql() { "$@" -X -v ON_ERROR_STOP=1 -d postgres -At; }
has() { [[ "$(sql "${@:2}" <<<"$1")" == 1 ]]; }

if ! has "SELECT 1 FROM pg_roles WHERE rolname = 'vauban_test'" "$@"; then
    sql "$@" <<<"CREATE ROLE vauban_test LOGIN PASSWORD 'vauban_test'"
fi
if ! has "SELECT 1 FROM pg_database WHERE datname = 'vauban_test'" "$@"; then
    # UTF8 whatever the server's own templates are.
    sql "$@" <<<"CREATE DATABASE vauban_test OWNER vauban_test ENCODING 'UTF8' TEMPLATE template0"
fi
# The copies take its schema.
cargo run --quiet -p vauban-supervisor -- migrate \
    --database-url postgresql://vauban_test:vauban_test@localhost/vauban_test </dev/null

for n in 1 2 3 4; do
    name="vauban_test_${n}"
    if has "SELECT 1 FROM pg_database WHERE datname = '${name}'" "$@"; then
        echo "${name}: already there"
        continue
    fi
    sql "$@" <<<"CREATE DATABASE ${name} TEMPLATE vauban_test OWNER vauban_test"
done

max="$(sql "$@" <<<'SHOW max_connections')"
if ((max < 500)); then
    sql "$@" <<<'ALTER SYSTEM SET max_connections = 500'
    echo "max_connections goes from ${max} to 500 when PostgreSQL restarts: restart it now."
fi
