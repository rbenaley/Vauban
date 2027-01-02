# ADR 016: Each protocol has its own vault domain, and every secret names its asset

**Status:** Accepted  
**Date:** 2026-12-31  
**Crate:** 1.0.0-rc.1  
**Related:**
[Vault Architecture 1.2](../technical/Vauban_Vault_Architecture_EN(1.2).md),
[Privsep Architecture 1.5](../technical/Vauban_Privsep_Architecture_EN(1.5).md),
[MCP Architecture 1.1](../technical/Vauban_MCP_Architecture_EN(1.1).md),
[ADR 012](012-db-mandate.md),
[ADR 013](013-signed-session-tokens.md)

## Context

The SSH, RDP, SQL and MCP secrets of assets were ciphertexts of one vault
domain, `credentials`, and each of the four proxies could have any of them
opened. A compromised RDP proxy, which parses what a target sends, could thus
ask for the SSH key of every server whose ciphertext it had seen.

The vault does not know whose secret it opens either. Only MCP secrets named
their asset. A compromised `vauban-web`, or whoever can write in the database,
could put the ciphertext of one SSH asset on another one, whose address and host
key it controls, and read the password there.

## Decision

1. **One domain per protocol**: `credentials_ssh`, `credentials_rdp`,
   `credentials_db`, `credentials_mcp`. The vault opens each for its proxy
   alone. `vauban-web` encrypts into all of them and opens none.

2. **A fifth domain for SSH gateways**, `credentials_gateway`. The SQL proxy
   signs in to the SSH gateway of an asset with the credential of an SSH asset.
   Each SSH secret is therefore encrypted twice, in two domains and with the
   same label, and the SQL proxy is given the second one. Every SSH asset gets
   the copy, whether it is a gateway or not: an asset becomes a gateway by being
   named in another one, when nobody types its secret and when `vauban-web`
   cannot read it.

3. **A label inside the ciphertext**, `shared::asset_secret`, version 1, frozen:

   ```text
   vauban-asset-secret:v1:<use>:<asset uuid>:<secret>
   ```

   The uses are `ssh_password`, `ssh_private_key`, `ssh_passphrase`,
   `ssh_push_password`, `rdp_password` and `sql_password`. Each proxy compares the label with the
   asset of the session token it has verified, and with what it asked the secret
   for. The label of MCP secrets, already stored, does not change
   (`shared::mcp_secret`).

4. **No request without an asset.** Pushing a public key and testing a key named
   no asset. They now carry the caller, the asset and the token that
   `vauban-access` signed for the operation, and the SSH proxy verifies it
   before it asks the vault. The one token taken is the one signed for who
   manages assets, at the address the asset has (`ssh-fetch`); a probe, signed
   for any address, opens no secret. The password typed for a push has a use of
   its own, `ssh_push_password`: no request can have a stored password sent
   with a push.

5. **No secret in clear.** The RDP proxy still accepted a password stored in
   clear by old releases. It is refused, as the SQL and MCP proxies do.

6. **An offline migration**, `vauban-supervisor migrate-asset-secrets`, with the
   master key. The running vault does not have the former key: a verb that
   converts a ciphertext would let a compromised `vauban-web` have any of them
   labelled for the asset it likes. The supervisor does not start before the
   command was run once, and names it.

### What the migration can and cannot tell

An old ciphertext of an SSH, RDP or SQL asset does not say whose it is. The first
time, one stored once is taken for the secret of the asset that holds it. Found
on two assets, it was copied: it is refused on both until the operator names the
owner (`--accept-shared <asset uuid>`), and the copies are then removed. For an
MCP asset, whose secret is sent as it is to a server, the operator is asked even
when the ciphertext is found once.

The command works in one transaction, with the table of assets locked. As soon
as one secret is in its new domain, the first time is over: an old ciphertext
found later comes from a backup or from somebody who kept one, and is refused
until its owner is named. What the asset says of itself is not believed: whoever
writes the ciphertext writes the mark.

A refused secret stays as it was and is opened by nobody. The bastion starts,
and an administrator enters the secret again. Once the command was run, a row
without the mark is a warning in the log and no longer stops the start.

## Consequences

- A compromised proxy opens the secrets of its protocol whose ciphertext it
  holds, and no others. The SQL proxy still opens every SSH secret through the
  copies: this is narrower than before for RDP and MCP, and not for SSH.
- The label is read by the proxy. A compromised proxy does not check it: the
  label stops who moves a ciphertext, the domain stops the proxies.
- **The label names the asset, not where it is.** A compromised `vauban-web`, or
  who writes in the database, can change the address of an asset and the
  identity pinned for it, and open a session: the secret goes there. Binding
  the secret to its address would stop it, and would also ask every secret again
  each time an asset moves, which was refused: the pinned identity is what
  protects a secret that moves, and it is as trusted as the database.
- `vauban-web` can still encrypt a secret **it is given** for any asset.
- A ciphertext copied before the migration, whose original was changed or
  deleted since, is found once and is taken for the one of its new asset. The
  list printed by `--dry-run` names the address of each asset and what its secret
  was: it is the moment to look for it.
- An upgrade needs one more command, service stopped.
- Going back to an earlier release needs the backup of the database: that
  release does not know the new domains.

## Rejected

- **The asset in the additional data of the encryption** (AES-GCM AAD). The
  vault would have to be told the asset by the caller. The one who lies about
  the ciphertext lies about the asset too, unless the vault verifies session
  tokens, which puts a parser of tokens in the process that must do the least.
- **Encrypting a copy for the SQL proxy only when an asset becomes a gateway.**
  Nobody can do it: `vauban-web` cannot read the secret.
- **Letting the SQL proxy open `credentials_ssh`.** It would then open what the
  SSH proxy is sent, and a separate domain keeps the copy removable on its own.
