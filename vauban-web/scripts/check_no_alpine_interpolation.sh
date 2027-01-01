#!/usr/bin/env bash
# Structural lint: no `{{ ... }}` inside an Alpine expression (`x-*`, `@*`
# and `:*` attributes) of the Askama templates.
#
# Why: Askama escapes for HTML, and the browser undoes it before Alpine
# evaluates the attribute as a script (the CSP allows 'unsafe-eval' for
# Alpine). `x-show="'{{ asset.name }}'.includes(search)"` ran whatever an
# asset was named. No filter makes a value safe there.
#
# Instead, the value goes in a data attribute, which the expression reads:
#   <div data-search="{{ asset.name }}"
#        x-show="$el.dataset.search.includes(search)">
#
# `{% if %}` around fixed text is allowed: it writes no value. Askama tags are
# set aside before the quotes are read, since a tag may hold some
# (`{{ x.unwrap_or("a") }}`), and attributes may span lines.
#
# The same detector is mirrored in Rust in
# tests/web/no_alpine_interpolation_test.rs, which also runs this script.
#
# Usage: check_no_alpine_interpolation.sh [template directory]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMPLATE_DIR="${1:-${ROOT}/templates}"
if [[ ! -d "${TEMPLATE_DIR}" ]]; then
    echo "[lint] template directory not found: ${TEMPLATE_DIR}" >&2
    exit 2
fi

# shellcheck disable=SC2016 # an awk program
DETECTOR='
function lines(text,    copy) { copy = text; return gsub(/\n/, "", copy) }
function blank(text, mark,    out, i, n) {
    out = mark
    n = lines(text)
    for (i = 0; i < n; i++) out = out "\n"
    return out
}
{ page = page $0 "\n" }
END {
    while (match(page, /\{[{%#]/)) {
        kind = substr(page, RSTART + 1, 1)
        close_tag = (kind == "{") ? "}}" : kind "}"
        out = out substr(page, 1, RSTART - 1)
        page = substr(page, RSTART)
        stop = index(substr(page, 3), close_tag)
        if (stop == 0) { out = out substr(page, 1, 2); page = substr(page, 3); continue }
        tag = substr(page, 1, stop + 3)
        out = out blank(tag, (kind == "{") ? "\001" : "\002")
        page = substr(page, stop + 4)
    }
    page = out page
    line = 1
    attribute = "[ \t\n\"\047/](x-[A-Za-z0-9:._-]+|@[A-Za-z0-9:._-]+|:[A-Za-z0-9._-]+)[ \t\n]*=[ \t\n]*(\"[^\"]*\"|\047[^\047]*\047)"
    while (match(page, attribute)) {
        found = substr(page, RSTART, RLENGTH)
        line += lines(substr(page, 1, RSTART - 1))
        if (index(found, "\001")) {
            name = substr(found, 2)
            sub(/[ \t\n]*=.*/, "", name)
            printf "%s:%d: %s\n", file, line + (substr(found, 1, 1) == "\n"), name
        }
        line += lines(substr(found, 1, RLENGTH - 1))
        page = substr(page, RSTART + RLENGTH - 1)
    }
}'

found=""
while IFS= read -r -d '' template; do
    found+="$(awk -v file="${template#"${TEMPLATE_DIR}/"}" "${DETECTOR}" "${template}")"
    found+=$'\n'
done < <(find "${TEMPLATE_DIR}" -type f -name '*.html' -print0)
found="$(sed '/^$/d' <<<"${found}")"

if [[ -n "${found}" ]]; then
    echo "[lint] a value is written inside an Alpine expression, which runs it:" >&2
    echo "${found}" >&2
    echo "       Put it in a data- attribute and read \$el.dataset in the expression." >&2
    exit 1
fi
echo "[lint] no template value inside an Alpine expression"
