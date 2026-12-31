# ADR 015: The identity Vauban forwards to an MCP server is signed with a composite key (RFC 10073)

**Status:** Accepted  
**Date:** 2026-12-31  
**Crate:** 1.0.0-rc.1  
**Related:**
[MCP Architecture 1.1](../technical/Vauban_MCP_Architecture_EN(1.1).md),
[Vault Architecture 1.2](../technical/Vauban_Vault_Architecture_EN(1.2).md),
[ADR 010](010-mcp-upstream-spki-pin.md),
[ADR 013](013-signed-session-tokens.md)

## Context

An MCP asset can forward the identity of the caller to its server. The
clear `X-Vauban-User-*` headers are for logs. What a server may base an
authorization on is `X-Vauban-Identity`, a compact JWT signed for each
request with a key pair that belongs to the asset.

The first version of that token, never released, was signed with
Ed25519 alone. The token lives 60 seconds, but the pair lives as long
as the asset, and its public half is given to a third party. Whoever
recovers the private half from the public one signs any user, for that
asset, until the server is given another key. A quantum adversary is
expected to do that to Ed25519.

[ADR 013](013-signed-session-tokens.md) rejected Ed25519 alone for the
session token with the same argument. The session token never leaves
the bastion, so its format is private to Vauban. This one is verified
by software Vauban does not ship: its format has to be one that
others can implement from a public text.

## Decision

1. **Ed25519 and ML-DSA-65, both required**, combined as
   `id-MLDSA65-Ed25519-SHA512` of
   [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html):

   ```text
   M          base64url(header) "." base64url(claims)
   Label      "COMPSIG-MLDSA65-Ed25519-SHA512"
   M'         "CompositeAlgorithmSignatures2025" || Label || 0x00 || SHA-512(M)
   signature  ML-DSA-65.Sign(M', ctx = Label) || Ed25519.Sign(M')
   ```

   The `0x00` is the length of the application context, which is empty,
   as the JOSE draft asks for the combinations it names. The ML-DSA
   half comes first in the key, the seed and the signature.

2. **A private `alg`:** `VAUBAN-ML-DSA-65-Ed25519`. The
   [JOSE draft](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)
   takes over a subset of RFC 10073 and gives this combination no name.
   A JWT library that does not know the name refuses the token; it does
   not verify half of it.

3. **An implementation of its own**, `shared::composite_sig`, checked
   against the test vector of the RFC. `shared::hybrid_sig` stays the
   format of the session token and is not used here.

4. **The token stays in the `X-Vauban-Identity` header.** A server can
   check the caller before it reads the body, and the proxy keeps
   rebuilding that body from checked fields only.

5. **One pair per asset, drawn whole.** The seed is 64 bytes, sealed by
   the vault under the label of the asset (`identity_key`). The public
   key is 1,984 bytes, shown on the asset page with its SHA-256
   fingerprint. The audit log names the fingerprint of each key Vauban
   makes, and of no other. The RFC forbids
   the reuse of a component key: the seed of a former Ed25519 pair is
   never taken over. The asset gets a new pair when it is saved on its
   page or at its next visit, audited before it is written, and the
   server has to be given the new public key. A seed found in clear in
   the database is replaced the same way, never sealed: Vauban writes
   none, so somebody else holds it.

6. **No fallback.** The proxy refuses a 32-byte seed, and a token that
   cannot be signed stops the request.

## Threat inventory

| Attacker | Entry | Language joined | Trust anchor | If file/packet rewritten |
| --- | --- | --- | --- | --- |
| Quantum adversary holding the public key | `X-Vauban-Identity` sent to the server | Compact JWT | Composite public key of the asset, copied out of band from the asset page | An Ed25519 half without its ML-DSA half is refused (`forged_token_with_a_valid_ed25519_half_only_is_rejected`) |
| Flaw found in ML-DSA-65 or in its implementation | Same | Same | Same | An ML-DSA half without its Ed25519 half is refused (`forged_token_with_a_valid_ml_dsa_half_only_is_rejected`) |
| MCP server that presents a token it received to another server | Same | JSON claims | A pair of its own for each asset, and `aud` | Refused by the signature, then by `aud` and `exp` (`attack_an_expired_token_another_asset_or_another_key_is_refused`) |
| Agent | `POST /mcp` | JSON-RPC, HTTP headers | Visit ticket `vbw_` | A header of that name sent by the agent is dropped: the proxy writes the headers of the upstream request itself (`e2e_agent_cannot_forge_forwarded_identity`) |
| Writer in the database | `assets.connection_config` | Label inside the vault ciphertext | Asset UUID and kind in the label | A seed of another asset or kind is refused at open (`attack_the_bearer_and_the_identity_key_swapped_are_refused`). A seed written in clear is never sealed (`attack_a_seed_written_in_clear_is_rejected_never_sealed`). A planted public key has its fingerprint in no audit line (`attack_a_planted_public_key_is_never_vouched_for_by_the_audit`), and the next open or discovery is refused and audited: the proxy compares it with the one of the seed (`attack_a_replaced_public_key_opens_no_visit`, `attack_a_discovery_with_a_replaced_public_key_is_not_made`). Until then the asset page shows it: compare its fingerprint with the audit log before giving a key to a server |

A compromised MCP proxy can sign for the assets whose sealed seed it
holds. That residual is the one MCP Architecture 1.1 accepts for the
upstream secret; this decision does not change it.

## Alternatives rejected

| Alternative | Why not |
|---|---|
| Ed25519 alone (`EdDSA`, RFC 8037) | Verified by every JWT library, and the pair outlives the assumption it rests on |
| ML-DSA-65 alone (RFC 9964) | Has a JOSE name, but makes a 0.1 crate the only guard, which ADR 013 already refused |
| Ed25519 with ML-DSA-44 | Named by the JOSE draft and about 1 kB shorter, but NIST category 2 where the rest of the product is in category 3 |
| P-256 or P-384 with ML-DSA-65 | Named by the JOSE draft, but brings ECDSA into a product that signs with Ed25519 |
| `shared::hybrid_sig` | A private construction: every server would need code written for Vauban |
| Two standard JWTs in two headers | A server that checks only the classical one works, and nobody sees that it is not protected |
| The token in the JSON-RPC body (`_meta`) | Removes the header size limit, but adds a field to a body whose content is rebuilt from checked fields |

## Costs

The token grows from about 0.4 kB to about 5 kB, on every request. A
server or a reverse proxy that accepts 8 kB of headers in total has
little room left, above all with an upstream bearer. The user guide
says so and the acceptance runbook tests that limit.

A server cannot verify the token with a stock JWT call. The
documentation gives the recipe, and `tools/mcp-lab/vauban_identity.py`
is a complete verifier of about a hundred lines on the Python
`cryptography` package.

`ml-dsa` is a 0.1 crate, pinned to an exact version. A change of
version goes through the RFC vector and the property tests again.

RFC 10073 gives existential unforgeability, not the uniqueness of a
signature: a server that refuses replays keeps the `jti`, never the
signature.

## Consequences

- The format is frozen from 1.0.0 on.
- When JOSE registers a name for this combination, Vauban can add it
  without a new key: the signed bytes include the header, the
  construction stays the same. That change needs its own decision, with
  a period during which servers accept both names.
- Rotation on demand is still missing: an asset changes its pair by
  being deleted and created again.
- The encryption of the connection to the server is out of scope. This
  decision protects who is calling, not traffic recorded today and
  decrypted later.
