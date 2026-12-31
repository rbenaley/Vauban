#!/bin/sh
# The FreeBSD package version of a Cargo version.
#
# Usage:  pkg-version.sh 1.0.0-rc.1      -> 1.0.0.r1
#         pkg-version.sh 1.0.0           -> 1.0.0
#
# In a package name the last hyphen separates the name from the version, so
# a Cargo pre-release (`1.0.0-rc.1`) cannot be used as it is. pkg(8) orders
# `1.0.0.r1` after 0.9.68 and before 1.0.0, which is what SemVer says of
# `1.0.0-rc.1`; `1.0.0.r2` comes before `1.0.0.r10`.
#
# Any other suffix is refused: its order in pkg(8) has not been checked, and
# a package that sorts wrongly is an upgrade that never happens.
set -e

_version="${1-}"
refuse() {
    echo "ERROR: no FreeBSD package version for '${_version}'" \
         "(want X.Y.Z or X.Y.Z-rc.N)" >&2
    exit 1
}
# sed reads lines: a second one must not hide behind a good first one.
[ "$(printf '%s\n' "${_version}" | wc -l)" -eq 1 ] || refuse
_converted=$(printf '%s\n' "${_version}" | LC_ALL=C sed -n -E \
    -e 's/^((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$/\1/p' \
    -e 's/^((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))-rc\.([1-9][0-9]*)$/\1.r\5/p')

[ -n "${_converted}" ] || refuse
printf '%s\n' "${_converted}"
