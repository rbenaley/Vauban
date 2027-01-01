#!/usr/bin/env bash
# Cargo runner of `just test`: Cargo hands it each test program and its
# arguments. The two large ones of vauban-web and the one of vauban-supervisor
# are split between processes, every other program runs as it is.
#
# Processes, not threads: inside each one the tests still run one by one, so
# what they share (a database, the environment, the statics) stays theirs.
# Those that use a database take one process for each numbered one that
# test_databases.sh lists, and leave the default one alone; the unit tests of
# the vauban-web library use none, and always take four.
#
# A filter or an option (`just test gwt_`) runs the program as it is.
set -euo pipefail

bin="$1"
shift
name="$(basename "${bin}")"
if [[ "$*" != "--test-threads=1" || -n "${VAUBAN_TEST_DATABASE_URL:-}" ]]; then
    exec "${bin}" "$@"
fi

urls=()
case "${name}" in
integration_tests-* | vauban_supervisor-*)
    while IFS= read -r url; do
        urls+=("${url}")
    done < <(bash "$(dirname "$0")/test_databases.sh" | tail -n +2)
    parts=${#urls[@]}
    if ((parts < 2)); then
        echo "These tests run one by one: see \`just create-test-databases\`."
        exec "${bin}" "$@"
    fi
    ;;
vauban_web-*) parts=4 ;;
*) exec "${bin}" "$@" ;;
esac

work="$(mktemp -d "${TMPDIR:-/tmp}/vauban-tests.XXXXXX")"
pids=()
finish() {
    # Those that still run are stopped with this script.
    kill ${pids[@]+"${pids[@]}"} 2>/dev/null || true
    rm -rf "${work}"
}
trap finish EXIT
trap 'exit 130' INT TERM

"${bin}" --list --format terse | sed -n 's/: test$//p' >"${work}/all"
total="$(wc -l <"${work}/all" | tr -d ' ')"
# The program of vauban-web itself has the same name and a few tests.
if ((total < 200)); then
    rm -rf "${work}"
    exec "${bin}" "$@"
fi

echo "${total} tests in ${parts} processes; each one is shown when all are done."
for ((i = 0; i < parts; i++)); do
    # One test in turn: the slow ones of a file go to different processes.
    names=()
    while IFS= read -r test; do
        names+=("${test}")
    done < <(awk -v n="${parts}" -v i="${i}" 'NR % n == i' "${work}/all")
    (
        if ((${#urls[@]} > 0)); then
            export VAUBAN_TEST_DATABASE_URL="${urls[i]}" DATABASE_URL="${urls[i]}"
        fi
        exec "${bin}" "$@" --exact "${names[@]}"
    ) >"${work}/${i}.log" 2>&1 &
    pids+=("$!")
done

failed=0
for pid in "${pids[@]}"; do
    wait "${pid}" || failed=1
done
pids=()
cat "${work}"/*.log

# No test is lost between the processes.
ran="$(awk '/^test result: / { n += $4 + $6 + $8 } END { print n + 0 }' "${work}"/*.log)"
if ((ran != total)); then
    echo "error: ${ran} tests ran out of ${total}" >&2
    failed=1
fi
exit "${failed}"
