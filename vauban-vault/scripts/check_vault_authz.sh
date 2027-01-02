#!/usr/bin/env bash
# VAU-002 -- structural lint: the vault MUST authorize every peer vault
# request against the per-peer capability matrix BEFORE doing any crypto.
#
# Regressions guarded against forever:
#
# 1. A peer vault verb reaching `handle_vault_request` WITHOUT first passing
#    `authz::is_authorized` (the pre-fix behavior: any peer could decrypt any
#    domain). Both `handle_peer_message` and `handle_supervisor_message` must
#    gate on the capability matrix.
#
# 2. The pre-fix unconditional forwarding arms
#    `other => handle_vault_request(channel, state, other)` -- both the peer
#    path and the "supervisor may forward in some topologies" path -- which
#    bypassed authorization entirely.
#
# 3. A fail-OPEN catch-all (`_ => true`) sneaking into the matrix, or the
#    fail-closed `_ => false` arm disappearing.
#
# 4. The anomaly counter (`requests_denied`) or the deny helper being dropped.
#
# Companion of:
#   - vauban-vault/src/authz.rs (mod tests: capability matrix)
#   - vauban-vault/src/main.rs (mod tests: VAU-002 behavioral + structural)
#   - vauban-web/tests/security/security_test.rs (vault structural pins)
#
# Returns non-zero on the first violation so it plugs into CI.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

errors=0

# Overridable so the lint's own tests can feed it a bad matrix.
AUTHZ="${VAULT_AUTHZ_FILE:-${ROOT}/src/authz.rs}"
MAIN="${VAULT_MAIN_FILE:-${ROOT}/src/main.rs}"

# Fixed-string / regex presence helpers that read from a here-string. We
# deliberately avoid `printf ... | grep -q` because `grep -q` exits on the
# first match, closing the pipe; with `pipefail` set, the upstream `printf`
# then dies with SIGPIPE and the whole pipeline reports failure even though
# the pattern WAS found. Here-strings have no upstream process and so are
# immune to that false negative.
has() { grep -qF -- "$1" <<<"$2"; }
hasE() { grep -qE -- "$1" <<<"$2"; }

# Rust source without its comments (`// ...`, `/* ... */`), read token by
# token: a `//` inside a string literal (a URL), a raw string or a char
# literal is code, not a comment. A per-line `sed 's|//.*$||'` cut such a
# string open and hid every arm after it from check 1b.
strip_rust_comments() {
    perl -0777 -pe '
        s{
            ( r(\#*)".*?"\2            # raw string
            | "(?:\\.|[^"\\])*"      # string
            | \x27(?:\\.|[^\x27\\\n])\x27  # char literal
            )
          | //[^\n]*                  # line comment
          | /\*.*?\*/                 # block comment
        }{ defined $1 ? $1 : "" }gsex
    ' "$1"
}

# ---- 1. authz.rs defines the matrix and is fail-closed ----
if [[ ! -f "${AUTHZ}" ]]; then
    echo "[lint] missing file: ${AUTHZ}" >&2
    exit 1
fi
# Strip Rust comments so docs mentioning a token do not count.
stripped_authz="$(strip_rust_comments "${AUTHZ}")"

for token in 'enum VaultPeer' 'fn is_authorized' 'VaultPeer::Supervisor' 'fn denied_response'; do
    if ! has "${token}" "${stripped_authz}"; then
        echo "[lint] forbidden: ${AUTHZ} no longer defines \`${token}\`"
        echo "       VAU-002: the per-peer capability matrix must stay intact."
        errors=1
    fi
done
if ! has '_ => false' "${stripped_authz}"; then
    echo "[lint] forbidden: ${AUTHZ} lost its fail-closed \`_ => false\` catch-all"
    echo "       VAU-002: is_authorized MUST default to deny."
    errors=1
fi
if has '_ => true' "${stripped_authz}"; then
    echo "[lint] forbidden: ${AUTHZ} contains a fail-OPEN \`_ => true\` arm"
    echo "       VAU-002: an unconditional allow re-opens the cross-domain hole."
    errors=1
fi

# ---- 1b. each proxy decrypts the secrets of its protocol, nothing more ----
# ADR 016. The vault cannot tell whose secret it opens, so a proxy checks the
# label inside the text itself; what the vault guarantees is that this peer
# never encrypts (it could then label a secret), never reads the domain of
# another protocol, and never uses an MFA verb.
#
# Read arm by arm, not line by line: rustfmt wraps a long arm over several
# lines (the peer on one, the verb or the domain on another). The match of
# `is_authorized` is cut at its top-level commas (and after a block body),
# each arm read as one line; an arm naming a proxy must be the decrypt of
# its own domains. An arm whose peer is a wildcard or a binding
# (`(_, ...)`, `(peer, ...)`) grants every peer, the proxies too: refused
# unless it denies (`=> false`).
authz_prod="$(sed '/^#\[cfg(test)\]/,$d' <<<"${stripped_authz}")"
proxy_grants="$(perl -e '
    my $s = do { local $/; <STDIN> };
    my $i = index($s, "fn is_authorized");
    if ($i < 0) { print "is_authorized not found\n"; exit 0 }
    my $rest = substr($s, $i);
    unless ($rest =~ /\bmatch\b[^{]*\{/g) { print "no match in is_authorized\n"; exit 0 }
    my ($p, $depth, $arm, $quoted, @arms) = (pos($rest), 1, "", 0);
    while ($p < length $rest) {
        my $c = substr($rest, $p++, 1);
        if ($quoted) {
            $arm .= $c;
            if ($c eq "\\") { $arm .= substr($rest, $p++, 1) }
            elsif ($c eq "\"") { $quoted = 0 }
            next;
        }
        if ($c eq "\"") { $quoted = 1; $arm .= $c; next }
        if ($c =~ /[({\[]/) { $depth++ }
        elsif ($c =~ /[)}\]]/) {
            $depth--;
            if ($depth == 0) { push @arms, $arm; last }
            if ($depth == 1 && $c eq "}" && $arm =~ /=>/) {
                $arm .= $c; push @arms, $arm; $arm = ""; next;
            }
        }
        if ($c eq "," && $depth == 1) { push @arms, $arm; $arm = ""; next }
        $arm .= $c;
    }
    for my $a (@arms) {
        (my $flat = $a) =~ s/\s+/ /g;
        my ($peer) = $flat =~ /^\s*\(\s*([^,]*?)\s*,/;
        my $wildcard = defined $peer && $peer !~ /VaultPeer::/;
        my ($body) = $flat =~ /=>\s*(.*?)\s*$/;
        next if $wildcard && defined $body && $body eq "false";
        if ($wildcard) { print "$flat\n"; next }
        my %own = (
            ProxySsh => "DOMAIN_SSH",
            ProxyRdp => "DOMAIN_RDP",
            ProxyMcp => "DOMAIN_MCP",
            ProxyDb => "DOMAIN_SQL || domain == DOMAIN_GATEWAY",
        );
        my @proxies = $flat =~ /VaultPeer::(Proxy\w+)/g;
        next unless @proxies;
        my @verbs = $flat =~ /Message::(\w+)/g;
        my $domain = @proxies == 1 ? $own{$proxies[0]} : undef;
        print "$flat\n" unless "@verbs" eq "VaultDecrypt"
            && defined $domain
            && defined $body
            && $body =~ /^(?:\{ )?domain == \Q$domain\E(?: \})?$/;
    }
' <<<"${authz_prod}")"
if [[ -n "${proxy_grants}" ]]; then
    echo "[lint] forbidden: ${AUTHZ} grants a proxy more than the secrets of its protocol"
    while IFS= read -r arm; do echo "       arm: ${arm}"; done <<<"${proxy_grants}"
    errors=1
fi

# ---- 2. main.rs wires the gate + anomaly counter ----
if [[ ! -f "${MAIN}" ]]; then
    echo "[lint] missing file: ${MAIN}" >&2
    exit 1
fi
stripped_main="$(strip_rust_comments "${MAIN}")"

for token in 'mod authz;' 'requests_denied' 'fn deny_vault_request' 'VaultPeer::from_channel_label' 'VaultPeer::Supervisor'; do
    if ! has "${token}" "${stripped_main}"; then
        echo "[lint] forbidden: ${MAIN} no longer references \`${token}\`"
        echo "       VAU-002: the authorization gate / anomaly counter is missing."
        errors=1
    fi
done

# is_authorized MUST be called in BOTH handle_peer_message and
# handle_supervisor_message (>= 2 call sites).
authz_calls="$(grep -cF 'authz::is_authorized' <<<"${stripped_main}" || true)"
if [[ "${authz_calls}" -lt 2 ]]; then
    echo "[lint] forbidden: \`authz::is_authorized\` appears ${authz_calls} time(s) in ${MAIN}"
    echo "       VAU-002: BOTH handle_peer_message and handle_supervisor_message"
    echo "       must gate vault verbs through the capability matrix."
    errors=1
fi

# ---- 2b. the service never reads the former domains of asset secrets ----
# `legacy_mcp_seal` and the `credentials` domain every protocol shared are for
# the offline migration. A service that derived those keys again would bring
# back an unlabelled way in, open to any proxy.
main_prod="$(sed '/^#\[cfg(test)\]/,$d' <<<"${stripped_main}")"
if hasE 'legacy_mcp_seal|"mcp_credentials"|"mcp_identity"|"credentials"|FORMER_DOMAIN' "${main_prod}"; then
    echo "[lint] forbidden: ${MAIN} uses a former domain of asset secrets"
    echo "       Only the offline migration (vauban-supervisor) may read it."
    errors=1
fi

# ---- 3. the pre-fix unguarded forwarding arm must be gone ----
if hasE '=>[[:space:]]*handle_vault_request\(' "${stripped_main}"; then
    echo "[lint] forbidden: ${MAIN} still forwards a vault verb directly via"
    echo "       \`=> handle_vault_request(...)\` (no authorization gate)."
    echo "       VAU-002: every call to handle_vault_request must be reached"
    echo "       only AFTER an is_authorized check."
    errors=1
fi

if [[ ${errors} -ne 0 ]]; then
    echo >&2
    echo "[lint] One or more VAU-002 vault authorization invariants violated." >&2
    echo "[lint] See vauban-vault/src/authz.rs and the VAU-002 tests in" >&2
    echo "[lint] vauban-vault/src/main.rs for the full coverage matrix." >&2
    exit 1
fi

echo "[lint] VAU-002: vault per-peer authorization intact (capability matrix"
echo "[lint]          fail-closed, both handlers gate before crypto, anomaly"
echo "[lint]          counter wired, no unguarded forwarding arm)"
