# ADR 011: SFTP access is carried by a short-lived bearer mandate

**Status:** Accepted (amended 2026-12-18)  
**Date:** 2026-11-29  
**Crate:** 0.9.64  
**Related:**
[SFTP Architecture 1.1](../technical/Vauban_SFTP_Architecture_EN(1.1).md),
[IAM Architecture 1.2](../technical/Vauban_IAM_Architecture_EN(1.2).md),
[ADR 001](001-recording-durability-per-protocol.md)

## Context

Users move files to and from SSH assets with native SFTP clients
(FileZilla, WinSCP, OpenSSH `sftp`). Those clients speak SSH to one
host with a user name and a password or a key. They cannot follow a
browser login, they reconnect in the background, and several open
parallel connections for one transfer.

Vauban must authenticate such a client, decide which asset it
reaches, and record what it does, without giving it an asset
credential and without storing a Vauban password in it.

## Decision

1. **A bearer mandate.** The user asks the web interface for a
   mandate for one asset. Vauban shows a secret once (`vbs_` and 64
   hexadecimal digits) and stores only its SHA3-256 hash. The SFTP
   client presents the secret as the password of the fixed user
   `vauban`. The secret names nothing: it designates a database row,
   and the row designates the asset.

2. **Second factor at issuance, every time.** A fresh TOTP code is
   required to issue a mandate, including from an open terminal. The
   SFTP client is not asked for a second factor.

3. **Two clocks.** The secret opens new connections during a short
   opening window (15 minutes by default) from the address that
   issued it. A connection that is open lives as long as a terminal
   session would: until the rule or the approval ends, or the maximum
   session duration is reached.

4. **A protocol of its own.** `sftp` is a protocol of access rules, a
   session type and a permission (`assets:connect_sftp`), distinct
   from `ssh`. Approvals are valid for one protocol.

5. **Bounded use.** One mandate holds at most two connections at a
   time. A new mandate for the same user and asset revokes the
   previous one. The holder or a supervisor can revoke a mandate, and
   revocation closes its connections.

## Alternatives rejected

| Alternative | Why not |
|---|---|
| Vauban user name and password in the SFTP client | The client stores them. A password that also opens the web interface would sit in a configuration file on a workstation, without a second factor. |
| Keyboard-interactive TOTP in the SFTP client | Clients reconnect and open parallel connections; each would prompt. Several clients do not support it for background reconnects. Users would be trained to type codes into a client on demand. |
| User public keys registered in Vauban | A long-lived credential outside the second factor, with its own enrollment and revocation lifecycle. It removes the per-use human step that issuance provides. |
| Asset and user encoded in the SSH user name (`user@asset`) | The client chooses the target. Authorization would depend on parsing a string supplied by the peer. |
| One clock (mandate lifetime = connection lifetime) | Either the secret lives for hours, or transfers are cut after minutes. |
| Reuse the `ssh` protocol and approvals | A shell approval would silently grant file transfer, and the reverse. The two are different privileges and leave different evidence. |
| A separate SFTP proxy process | `vauban-proxy-ssh` already holds SSH to assets, the vault path and the recording path. A new process would add pipes and a second place where asset credentials are decrypted. |

## Threat inventory

| Attacker | Entry | Language joined | Trust anchor | If the input is rewritten |
| --- | --- | --- | --- | --- |
| Host on the SFTP port | TCP, then SSH | SSH, then relayed SFTP | Hash of the mandate secret; host key of the listener shown at issuance | An unknown address gets a reset and no banner (`attack_unknown_address_gets_no_banner`); the channel is never a shell or a tunnel (`attack_shell_exec_and_forward_are_rejected`) |
| Holder of a copied secret | Password field | Password authentication | Row of `sftp_mandates`: hash, window, address | Refused from another address (`attack_mandate_from_other_address_is_rejected`), after the window (`attack_mandate_after_window_is_rejected`), after revocation (`attack_revoked_mandate_is_rejected`), beyond two connections (`attack_third_connection_of_a_mandate_is_rejected`) |
| Compromised `vauban-web` | Issuance request | bincode IPC | `sftp` rule evaluated by `vauban-access`; asset read from the database | An asset outside the rule is refused (`attack_mandate_for_asset_outside_rule_is_rejected`); an `ssh` approval grants nothing (`attack_ssh_approval_does_not_grant_sftp_mandate`) |
| Malicious asset | SFTP answers | SFTP | Pinned host key of the asset | A mismatch closes both hops (`attack_target_host_key_mismatch_closes_both_sides`); an oversized answer closes the connection (`attack_oversized_answer_of_the_target_closes_connection`) |
| Reader of the journal | `session.sftp.jsonl` | JSON | BLAKE3 in `meta.json`, written by `vauban-audit` | An altered journal no longer matches its seal (`forged_journal_fails_integrity_check`); markup in a path is rendered as text (`attack_path_with_markup_is_rendered_as_text`) |

A compromised `vauban-proxy-ssh` is outside this table. It sees the
secrets presented to it and the credentials of the assets reached
through it.

**Amended 2026-12-18 (crates 0.9.65).** As accepted, this ADR also
said that the proxy held the symmetric key of the session token it
presents to the broker, and could fabricate one. That is no longer
true: the token is signed by `vauban-access` and the proxy holds a
verifying key only. See [ADR 013](013-signed-session-tokens.md).

## Consequences

- No asset credential and no Vauban password is stored in an SFTP
  client. What is stored is worth one asset, one address, a few
  minutes of connection opening.
- A user needs a TOTP device to use SFTP.
- The secret is a bearer credential. Within its window, at its
  address, its holder is the user.
- Two workstations behind one NAT address are not separated by the
  address filter. A user whose browser and SFTP client leave through
  different addresses is refused.
- A transfer in progress is cut by rule expiry, revocation, operator
  termination, and a restart of `vauban-proxy-ssh` or `vauban-web`.
- Rules and approvals written for `ssh` grant no file transfer.
  Administrators add `sftp` where they want it.
