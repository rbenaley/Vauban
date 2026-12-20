# ADR 013: Session tokens are signed with a hybrid key, and only `vauban-access` signs

**Status:** Accepted  
**Date:** 2026-12-18  
**Crate:** 0.9.65  
**Related:**
[AccessGuard Architecture 1.1](../technical/Vauban_AccessGuard_Architecture_EN(1.1).md),
[Privilege Separation Architecture 1.5](../technical/Vauban_Privsep_Architecture_EN(1.5).md),
[SFTP Architecture 1.1](../technical/Vauban_SFTP_Architecture_EN(1.1).md),
[ADR 011](011-sftp-mandate.md),
[ADR 012](012-db-mandate.md)

## Context

A session token binds a session opening to a decision of
`vauban-access`: the supervisor verifies it before it connects, the
protocol proxy before it opens anything. Until 0.9.64 the token was
authenticated by a BLAKE3 keyed MAC, and the supervisor gave the same
32-byte key to `vauban-access` and to every proxy.

A service that can verify a MAC can also compute one. A compromised
proxy could therefore build a token for a host and port of its choice
and obtain a connection from the broker. The SFTP architecture wrote
this as a limit (revision 1.0, §14.3), and ADR 011 with it. A fifth
proxy is about to be added for SQL access (ADR 012): it must not be
born holding a key that issues tokens.

## Decision

1. **A signature, not a MAC.** The token is signed. Verifying and
   signing use two different keys.

2. **Hybrid: Ed25519 and ML-DSA-65.** A token is valid when both
   signatures are. This matches the post-quantum posture of the
   product: breaking one algorithm does not forge a token. Both
   signatures cover the same bytes, under a label of their own
   (`vauban:v2:session_token`) framed by its length.

3. **The supervisor draws the pair, at each start.** In memory, never
   written. It gives the issuer key to `vauban-access` alone, as two
   32-byte seeds, and the verifying key to each protocol proxy. It
   keeps both: it verifies with one and hands the other to
   `vauban-access` again when that child restarts. No key at rest, no
   dependency on the vault, no rotation message, no window with two
   keys.

4. **A dry switch.** The token is in version 2. Version 1 is refused
   everywhere, on its first byte. The symmetric key, its variable
   (`VAUBAN_SESSION_TOKEN_KEY`) and the MAC code are removed in the
   same change, for the four proxies together.

5. **One encoding, bounded.** The bytes that travel are the bytes
   that are signed. Each field has its own bound, and a token must be
   consumed to its last byte.

6. **The broker checks who is asking.** A target is served to
   `vauban-web` or to the proxy of that target, before the token is
   read. This is defence in depth, independent of the signature.

7. **The MCP visit ticket no longer derives from the token.** It is a
   random value of its own (`vbw_`, 256 bits). The token never leaves
   the bastion. Decided the same day, shipped in the same release.

8. **The format carries what SQL access needs:** the SSH gateway
   asset that owns the endpoint, when there is one, and the revision
   of the asset's route. Other protocols leave both empty.

## What this guarantees, and what it does not

- No proxy and no key-less service holds anything that signs. A token
  built by a compromised proxy fails the signature. This is covered
  by attack tests, and a test reads the sources of every service and
  fails if one of them names the issuer key.
- The supervisor holds the issuer key. This is not a weakening: it
  opens the broker's sockets itself and needs no token to do so. It
  is the trust base. No document claims that the issuer key never
  leaves `vauban-access`.
- A compromised proxy still sees what it handles for its own
  sessions.

## Alternatives rejected

| Alternative | Why not |
|---|---|
| Ed25519 alone | Smaller and faster, but the only signature of the product a quantum adversary could forge. The token is short-lived, yet the key pair lives as long as the bastion runs |
| ML-DSA-65 alone | A 0.1 crate as the only guard of every session opening |
| A key pair created by `vauban-access` | Needs a new message to publish the verifying key, and a rule for proxies that stayed up when `vauban-access` restarts |
| A key at rest, in the vault or a file | A secret to protect, rotate and back up, for a token that lives 30 seconds |
| A transition with both versions accepted | Keeps the weakness alive during the transition, for services that are always upgraded together |
| One MAC key per proxy | The supervisor would verify with every key, and each proxy could still forge for its own target |

## Costs

Measured on a developer workstation, release build: 83 µs to sign,
38 µs to verify; a 3,373-byte signature, a 1,984-byte verifying key,
a token of about 3.5 kB. An opening costs one signature and two
verifications. The token travels over IPC only, whose message limit
is 256 KiB. The measures on the FreeBSD target are part of the
acceptance runbook.

`ml-dsa` is a 0.1 crate. `shared` pins it to an exact version; a
change of version goes through the property tests of
`shared::hybrid_sig` and `shared::session_token` again.

## Consequences

- Upgrading from 0.9.64 replaces every binary together. A 0.9.64
  proxy cannot run under a 0.9.65 supervisor: it would look for a
  variable that no longer exists and refuse to start.
- Restarting the bastion draws a new pair: tokens in flight at that
  instant are refused. They live 30 seconds, and the sessions they
  would have opened are closed by the restart anyway.
- `vauban-web` no longer carries its own copy of the hybrid
  signature; the implementation is `shared::hybrid_sig`.
- The limit of SFTP Architecture 1.0 §14.3 about a compromised proxy
  and the token is withdrawn in revision 1.1.
