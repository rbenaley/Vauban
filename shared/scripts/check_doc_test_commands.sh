#!/usr/bin/env bash
# The test commands of the documents do what they say.
#
# `cargo test ... -- filter -- --test-threads=1` gives the test binary a second
# `--`: what follows is a filter, and the option is not read. Tests that share a
# database then run at the same time. One `--` only.
set -euo pipefail
cd "$(dirname "$0")/../.."

found="$(grep -rnE 'cargo test [^`]* -- [^`]* -- --' --include='*.md' docs README.md || true)"
if [[ -n "${found}" ]]; then
    echo "[lint] a second \`--\` hides the options that follow it:" >&2
    echo "${found}" >&2
    exit 1
fi
echo "[lint] the test commands of the documents are read whole"
