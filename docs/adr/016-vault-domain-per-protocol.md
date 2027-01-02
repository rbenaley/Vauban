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
   `rdp_password` and `sql_password`. Each proxy compares the label with the
   asset of the session token it has verified, and with what it asked the secret
   for. The label of MCP secrets, already stored, does not change
   (`shared::mcp_secret`).

4. **No request without an asset.** Pushing a public key and testing a key named
   no asset. They now carry the caller, the asset and the token that
   `vauban-access` signed for the operation, and the SSH proxy verifies it
   before it asks the vault.

5. **No secret in clear.** The RDP proxy still accepted a password stored in
   clear by old releases. It is refused, as the SQL and MCP proxies do.

6. **An offline migration**, `vauban-supervisor migrate-asset-secrets`, with the
   master key. The running vault does not have the former key: a verb that
   converts a ciphertext would let a compromised `vauban-web` have any of them
   labelled for the asset it likes. The supervisor does not start while an asset
   still holds a secret of before, and names the command.

### What the migration can and cannot tell

An old ciphertext of an SSH, RDP or SQL asset does not say whose it is. Stored
once, it is taken for the secret of the asset that holds it. Found on two
assets, it was copied: it is refused on both until the operator names the owner
(`--accept-shared <asset uuid>`). On an asset already migrated it came later,
and is refused the same way. For an MCP asset, whose secret is sent as it is to
a server, the operator is asked even when the ciphertext is found once.

A refused secret stays as it was and is opened by nobody. Its asset counts as
migrated, so that the bastion starts and an administrator can enter the secret
again.

## Consequences

- A compromised proxy opens the secrets of its protocol whose ciphertext it
  holds, and no others. The SQL proxy still opens every SSH secret through the
  copies: this is narrower than before for RDP and MCP, and not for SSH.
- The label is read by the proxy. A compromised proxy does not check it: the
  label stops `vauban-web` and the database, the domain stops the proxies.
- `vauban-web` can still encrypt a secret **it is given** for any asset.
- A ciphertext copied before the migration, whose original was changed or
  deleted since, is found once and is taken for the one of its new asset. The
  list printed by `--dry-run` is the moment to look for it.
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
