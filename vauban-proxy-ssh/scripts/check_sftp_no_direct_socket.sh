#!/usr/bin/env bash
# Structural lint: the SFTP listener opens no socket by itself.
#
# It accepts on a socket the supervisor bound and receives the socket to
# the target from the supervisor, against a session token. A `bind` or a
# `connect` under src/sftp/ would be a way around both.
# Uses grep (not rg) so cargo-test sandboxes without ripgrep still pass.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SFTP="${ROOT}/src/sftp"
errors=0

fail() {
    echo "[lint] $*" >&2
    errors=1
}

# Production files only: the tests build their own sockets.
prod_files() {
    find "${SFTP}" -name '*.rs' ! -name '*_tests.rs' ! -name 'testkit.rs'
}

while IFS= read -r file; do
    # Stop at the unit tests of the file.
    body="$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "${file}")"
    for pattern in 'TcpListener::bind' 'TcpStream::connect' 'client::connect\(' 'UdpSocket' 'UnixStream::connect'; do
        if grep -Eq "${pattern}" <<<"${body}"; then
            fail "${file#"${ROOT}/"}: ${pattern} (the supervisor brokers every socket)"
        fi
    done
    if grep -Eq 'DirectFallback::Allowed' <<<"${body}"; then
        fail "${file#"${ROOT}/"}: the SFTP path must never allow a direct connect"
    fi
done < <(prod_files)

if ! grep -Eq 'direct_fallback: DirectFallback::Refused' "${ROOT}/src/sftp_backend.rs"; then
    fail "src/sftp_backend.rs must authenticate with DirectFallback::Refused"
fi

# The decoder crate is named in one file.
while IFS= read -r file; do
    case "${file}" in
        */wire.rs|*/wire_tests.rs) continue ;;
    esac
    if grep -q 'russh_sftp' "${file}"; then
        fail "${file#"${ROOT}/"}: russh_sftp is named outside sftp/wire.rs"
    fi
done < <(find "${ROOT}/src" -name '*.rs')

if [[ "$errors" -ne 0 ]]; then
    exit 1
fi
echo "[lint] sftp listener opens no socket by itself"
exit 0
