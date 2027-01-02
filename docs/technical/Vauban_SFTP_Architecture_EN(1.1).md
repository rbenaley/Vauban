# Vauban SFTP Architecture

**Version:** 1.1  
**Date:** 18 December 2026  
**Author:** Richard Ben Aleya

> Supersedes
> [Vauban_SFTP_Architecture_EN(1.0).md](Vauban_SFTP_Architecture_EN(1.0).md).
>
> **1.1 (crates 0.9.65):** the session token is signed by
> `vauban-access` and `vauban-proxy-ssh` holds a verifying key only.
> A compromised proxy can no longer fabricate a token: the limit
> written in §14.3 of revision 1.0 is withdrawn, and what remains
> true of a compromised proxy is kept. Nothing else changes in SFTP.
>
> This document describes SFTP access for native clients (FileZilla,
> WinSCP, OpenSSH `sftp`), introduced with crates **0.9.64**. It is
> written for a security architect, an auditor or an integrator who
> knows SSH and SFTP and is new to Vauban. It answers four questions
> without opening the code: who holds which secret, what can reach the
> target, what is recorded, and what cuts a connection.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Architecture Overview](#2-architecture-overview)
3. [The Mandate](#3-the-mandate)
4. [Who Holds What](#4-who-holds-what)
5. [Life of a Connection](#5-life-of-a-connection)
6. [The Two Clocks](#6-the-two-clocks)
7. [The SFTP Listener](#7-the-sftp-listener)
8. [Networking and Confinement](#8-networking-and-confinement)
9. [Access Rule, Approval and Second Factor](#9-access-rule-approval-and-second-factor)
10. [Journal and Evidence](#10-journal-and-evidence)
11. [Revocation and Termination](#11-revocation-and-termination)
12. [Web Surfaces](#12-web-surfaces)
13. [Stable Codes](#13-stable-codes)
14. [Architecture Decisions and Limits](#14-architecture-decisions-and-limits)
15. [Test Pyramid](#15-test-pyramid)

---

## 1. Introduction

### 1.1 Background

Vauban gives access to SSH assets through a terminal in the browser.
A terminal does not move files. Administrators who must push a
package or pull a log file use an SFTP client on their workstation,
and without a path through the bastion they would need a direct
network route and a copy of the asset credential. Both defeat the
purpose of a bastion.

SFTP access closes that gap. The user keeps the client they know. The
client connects to Vauban, not to the asset. Vauban authenticates the
user, opens the connection to the asset with the credential it holds
in its vault, relays the SFTP conversation, and writes a journal of
every request.

### 1.2 What Vauban Adds

| Concern | Answer |
|---|---|
| Authentication | A one-time secret, the **mandate**, issued in the web interface after a fresh TOTP code. No user password and no asset credential is typed into the SFTP client. |
| Authorization | A dedicated `sftp` protocol in access rules, a dedicated permission, and approvals that are valid for one protocol only. |
| Reach | The client names no host. The mandate designates one asset; Vauban opens the second hop itself. |
| Evidence | One journal line per SFTP request with its status, and a BLAKE3 hash of each file transferred in one contiguous pass. |
| Control | A mandate can be revoked and a connection terminated at any time; rule expiry cuts an open transfer. |

### 1.3 Vocabulary

| Term | Meaning |
|---|---|
| Mandate | The right, given to one user for one asset, to open SFTP connections during a short window. It is carried by a secret. |
| Secret | The string the user pastes as the password in the SFTP client: `vbs_` followed by 64 hexadecimal digits. |
| Opening window | The period during which the secret can open a new connection. Fifteen minutes by default. |
| Connection deadline | The instant at which an open connection is closed, whatever it is doing. |
| First hop | The SSH connection from the SFTP client to Vauban. |
| Second hop | The SSH connection from Vauban to the asset. |
| Listener | The SSH server inside `vauban-proxy-ssh` that accepts the first hop. It serves the `sftp` subsystem and nothing else. |
| Bridge | The code that relays SFTP bytes between the two hops without changing them. |
| Journal | The file `session.sftp.jsonl` that records the requests of one connection. |
| Broker | The part of the supervisor that opens outbound TCP sockets on behalf of sandboxed services. |

### 1.4 Related Documents

| Document | Relation |
|---|---|
| [Privilege Separation Architecture](Vauban_Privsep_Architecture_EN(1.5).md) | Process model, pipes, sandbox, listener and host key descriptors |
| [Session Recording Architecture](Vauban_Recording_Architecture_EN(1.11).md) | Recording formats, durability, integrity seal |
| [IAM Architecture](Vauban_IAM_Architecture_EN(1.2).md) | Permissions, access rules, approvals |
| [AccessGuard Architecture](Vauban_AccessGuard_Architecture_EN(1.1).md) | Periodic re-check of an open session; the signed session token (§6) |
| [ADR 011](../adr/011-sftp-mandate.md) | Why a bearer mandate, two clocks and a second factor at issuance |
| [SFTP smoke test](../runbooks/sftp_mandate_smoke_test.md) | Acceptance procedure on a live instance |
| [SFTP User Guide](../user/Vauban_SFTP_User_Guide_EN.md) | Administrator and user walkthrough, client settings |

---

## 2. Architecture Overview

SFTP access adds no process. The listener lives in `vauban-proxy-ssh`,
the service that already holds SSH sessions to assets. The mandate is
decided by `vauban-access`, the service that already decides session
access. The supervisor binds the port and opens outbound sockets, as
it does for the other proxies.

```mermaid
flowchart LR
    C[SFTP client] -->|"TCP, SSH, sftp"| P[vauban-proxy-ssh]
    B[Browser] -->|HTTPS| W[vauban-web]
    W -->|"issue, revoke"| A[vauban-access]
    W -->|"announce address, close"| P
    P -->|"resolve mandate, re-check"| A
    P -->|"connect request"| S[vauban-supervisor]
    S -->|"socket, journal file"| P
    P -->|decrypt credential| V[vauban-vault]
    P -->|"seal of the journal"| U[vauban-audit]
    P -->|"SSH, sftp"| T[Asset]
    P -->|session state| W
```

No pipe was added between services. Every arrow between Vauban
processes above uses a pipe that existed before SFTP. The proxy gains
one listening socket and one host key descriptor, both inherited from
the supervisor.

| Crate | What it gained |
|---|---|
| `shared` | Protocol name `sftp`, mandate vocabulary and limits, IPC messages, generic host key handling for an embedded SSH server |
| `vauban-db` | Table `sftp_mandates`, link from a session to its mandate |
| `vauban-access` | Issuance, resolution, revocation, list of announced addresses, approval per protocol |
| `vauban-supervisor` | Configuration section `[ssh.sftp]`, listener, host key, broker guard, lease of the journal file |
| `vauban-proxy-ssh` | The listener, the second hop, the bridge, the decoder, the journal |
| `vauban-audit` | Seal (`meta.json`) of an SFTP journal |
| `vauban-web` | Rule and permission vocabulary, issuance, mandate list, session lifecycle, journal page |
| `vauban-web-evidence` | Hydration and integrity of the `sftp-jsonl-v1` format |

---

## 3. The Mandate

### 3.1 Issuance

A user issues a mandate from two places: the asset list, or the
toolbar of an open SSH terminal. Both show the same dialog and ask
for the same thing: the current code of the authenticator app.

The order of checks is fixed. `vauban-web` verifies the CSRF token,
the permission `assets:connect_sftp`, the ownership of the terminal
session when the request comes from a terminal, and the TOTP code.
Only then does it draw the secret and ask `vauban-access` to create
the mandate. `vauban-access` does not trust that request: it reads
the asset from the database, evaluates the `sftp` access rule for the
user, and looks for a valid `sftp` approval when the rule requires
one.

A user without a TOTP device gets no mandate
(`attack_mandate_without_totp_is_rejected`). A code that was already
used creates none (`attack_replayed_totp_creates_no_mandate`).

### 3.2 The Secret

The secret is `vbs_` followed by 64 hexadecimal digits: 256 bits
drawn from the system random generator. It is shown once, in the
dialog, with the host name, the port, the user name `vauban`, the
fingerprint of the listener host key, and the end of the opening
window.

Vauban stores the SHA3-256 hash of the secret and its first eight
characters, which label the mandate in the list. The secret itself is
never written to the database, to a log or to an audit event.

The secret names nothing. It carries no host, no asset identifier and
no credential. Presenting it designates one database row, and that
row designates the asset. A client therefore cannot choose its target
(`attack_client_cannot_choose_the_target`), and a string that does
not have the shape of a secret is refused before any lookup
(`password_without_the_shape_of_a_secret_is_refused_before_any_lookup`).

### 3.3 States

```mermaid
stateDiagram-v2
    [*] --> Open: issued after TOTP
    Open --> Closed: opening window ends
    Open --> Revoked: owner, supervisor, new mandate, policy
    Closed --> Revoked: owner, supervisor, policy
    Closed --> [*]: last connection ends
    Revoked --> [*]
```

A mandate in the **Open** state accepts new connections from the
announced address. In the **Closed** state the secret is refused, but
connections opened earlier continue until their own deadline. A
**Revoked** mandate refuses the secret, and revocation by the owner
or a supervisor also closes the connections it opened.

Issuing a new mandate for the same user and asset revokes the
previous one with the reason `superseded`. Its open connections
continue: the user replaced a secret, not a transfer.

### 3.4 What a Mandate Records

| Field | Role |
|---|---|
| Identifier | Public UUID of the mandate |
| User, asset | Holder and target |
| Secret hash | SHA3-256 of the secret, unique |
| Secret prefix | First eight characters, for display |
| Allowed address | Address of the browser at issuance, in canonical form |
| Issued at, window end | Bounds of the opening window |
| Issued from | `terminal` or `asset_list` |
| Parent session | The SSH session the request came from, if any |
| Revocation | Instant, author and reason |
| Last use | Last accepted resolution |

---

## 4. Who Holds What

Three secrets take part in a transfer. No process outside the proxy
holds more than one, and the user's workstation holds only the
weakest.

| Secret | Who knows it | Where it is stored | What it opens |
|---|---|---|---|
| Mandate secret | The user, and the SFTP client it was pasted into | Only its SHA3-256 hash, in the database | New connections to one asset, from one address, during the opening window |
| Asset credential | `vauban-vault`; `vauban-proxy-ssh` for the time of one connection | Encrypted in the database | The asset account |
| Session token | Signed by `vauban-access`; carried by `vauban-proxy-ssh`; verified by the supervisor | Memory only, 30 seconds | One outbound socket from the broker, to the target of the session |
| Session-token issuer key | `vauban-access`, and the supervisor that draws it | Memory only, new at each start of the bastion | Signing a session token |

The asset credential never reaches the workstation, the browser or
`vauban-web`. `vauban-access` returns it encrypted with the
resolution; the proxy asks the vault to decrypt it, uses it for the
second hop and drops it.

The mandate secret travels inside the first SSH hop, so it is
protected by the transport once the client has checked the host key
of the listener. The dialog shows the fingerprint for that purpose.

---

## 5. Life of a Connection

```mermaid
sequenceDiagram
    participant C as SFTP client
    participant P as vauban-proxy-ssh
    participant A as vauban-access
    participant S as vauban-supervisor
    participant T as Asset

    C->>P: TCP
    P->>P: address announced? otherwise reset
    C->>P: SSH, user vauban + secret
    P->>A: resolve (secret hash, peer address)
    A->>A: mandate, window, address, sftp rule, approval
    A->>A: create session (sftp, connecting)
    A-->>P: target, encrypted credential, token, deadline
    P->>S: connect request (session token)
    S-->>P: socket to the target
    P->>S: lease of session.sftp.jsonl
    P->>T: SSH, pinned host key, subsystem sftp
    P-->>C: authentication accepted
    C->>P: subsystem sftp
    P->>P: bridge, decoder, journal
```

The client learns that its authentication succeeded only after the
second hop is open and the journal file is leased. Any failure before
that point comes back as a plain authentication failure. The client
sees the same answer for an unknown secret, a closed window, a wrong
address, an unreachable asset or a host key mismatch; the cause is
written in the logs and the audit trail of Vauban, not sent to the
peer.

A session row exists from the moment `vauban-access` accepts the
resolution. It has the type `sftp`, never `ssh`: lists, filters,
dashboards and evidence treat it as its own kind of session.

One client connection may open several `sftp` channels (some clients
do so for parallel transfers). Each opens a channel on the second hop
that is already established. A connection holds at most eight.

---

## 6. The Two Clocks

A mandate and a connection do not expire together. Tying them would
force a choice between a long-lived secret and transfers cut after
fifteen minutes. Vauban keeps the secret short and lets the transfer
live as long as a terminal session would.

```mermaid
gantt
    dateFormat HH:mm
    axisFormat %H:%M
    section Mandate
    Opening window (15 min)        :m1, 10:00, 15m
    Secret refused                 :crit, m2, 10:15, 105m
    section Connection opened at 10:05
    Transfer in progress           :c1, 10:05, 115m
    Rule validity ends             :milestone, 12:00, 0m
```

**Opening window.** It ends at the earliest of the issuance time plus
`max_mandate_minutes`, and the expiry of the approval when the rule
requires one. `vauban-access` computes it at issuance. At every
resolution it also evaluates the rule again, so a rule that was
disabled, expired or withdrawn closes the window at once
(`attack_rule_disabled_after_issuance_is_rejected`,
`attack_rule_expired_after_issuance_is_rejected`,
`attack_approval_revoked_after_issuance_is_rejected`).

**Connection deadline.** It is the earlier of the expiry of the
approval and the opening time plus the maximum session duration.
`vauban-access` returns it with the resolution and the proxy arms it.
It may be absent, as for a terminal under a rule with no limit. A
connection does not outlive its deadline
(`attack_connection_survives_no_deadline`).

The end of validity of the rule is not part of the armed deadline. It
is enforced by the re-check below: a connection ends within thirty
seconds of the rule ending.

A connection with no deadline is not kept forever. `vauban-web` marks
as disconnected a session that has run for 24 hours without one, and
tells the proxy to close it.

Between the two, every thirty seconds, the proxy asks `vauban-access`
whether the session is still allowed. A refusal closes the connection
with the cause `access_revoked`.

---

## 7. The SFTP Listener

The listener is an SSH server reduced to one use. Its banner is
`SSH-2.0-Vauban`, with no library name or version
(`attack_banner_discloses_no_library_or_version`). It has an Ed25519
host key and a short list of modern algorithms.

| Request | Answer |
|---|---|
| Password, user `vauban` | Mandate resolution, second hop, journal lease. Accepted only if all succeed. |
| Password, any other user | Rejected without a call to `vauban-access`, in the same way as a wrong secret |
| Public key, keyboard-interactive, none | Rejected |
| Session channel | Accepted |
| Subsystem `sftp` | Accepted, then bridged |
| Any other subsystem, shell, PTY, exec, agent forwarding | Channel failure |
| `direct-tcpip`, `forwarded-tcpip`, X11, streamlocal | Refused, administratively prohibited |
| Port forwarding requests | Refused |

A mandate therefore never yields a shell or a tunnel
(`attack_shell_exec_and_forward_are_rejected`,
`attack_other_subsystem_is_rejected`,
`attack_publickey_auth_is_rejected`,
`attack_none_and_keyboard_interactive_are_rejected`).

The listener is bounded. The constants below are fixed in the code
and pinned by a test; the last two lines are configuration keys.

| Bound | Value |
|---|---|
| Password attempts per connection | 1 |
| Unauthenticated connections per address | 4 |
| Connections for the process | 256 |
| Time to authenticate | 30 seconds |
| Length of one SFTP packet | 256 KiB |
| Open handles per connection | 64 |
| Requests awaiting an answer per connection | 128 |
| Length of a handle | 256 bytes |
| Length of a path | 4096 bytes |
| `sftp` channels per connection | 8 |
| Connections open per mandate (`max_connections_per_mandate`) | 2 |
| Opening window in minutes (`max_mandate_minutes`) | 15 |

A bound that is reached closes the connection on both sides and
leaves a line in the journal. The corresponding tests are
`attack_second_password_attempt_is_rejected`,
`attack_fifth_unauthenticated_connection_of_an_address_is_reset`,
`attack_oversized_packet_closes_connection`,
`attack_handle_exhaustion_closes_connection`,
`attack_pipelined_request_flood_closes_connection`,
`attack_overlong_path_closes_connection`,
`attack_oversized_handle_from_the_client_closes_connection` and
`attack_third_connection_of_a_mandate_is_rejected`.

---

## 8. Networking and Confinement

### 8.1 Privilege Boundaries

```mermaid
flowchart TB
    subgraph SUP["vauban-supervisor"]
        L["bind listener<br/>open host key"]
        BR["TCP broker<br/>anti-SSRF guard"]
        FB["file broker<br/>journal lease"]
    end
    subgraph PX["vauban-proxy-ssh"]
        LS["SFTP listener"]
        BG["bridge + decoder"]
    end
    subgraph AC["vauban-access"]
        MD["mandate decisions"]
    end
    L -->|"inherited descriptors"| LS
    LS -->|"secret hash, address"| MD
    MD -->|"target, token, deadline"| LS
    LS -->|"connect request + token"| BR
    BR -->|"connected socket"| BG
    FB -->|"journal descriptor"| BG
```

The supervisor starts as root and drops privileges after it has
prepared the descriptors below. `vauban-proxy-ssh` and `vauban-access`
each run in a sandbox with their own user. The proxy opens no path
and creates no socket. Everything it touches is a descriptor it
received.

### 8.2 The Listening Socket

The supervisor binds the address `bind_addr` of `[ssh.sftp]` before
it drops privileges, so a port below 1024 is possible. The socket is
inherited by the proxy, restricted to the rights a listening socket
needs. When the proxy is restarted, it receives the same socket again;
the port does not close in between.

### 8.3 The Host Key

The Ed25519 host key is created by the supervisor on first start,
with mode 0600, at `host_key_path`. The proxy receives an open
descriptor on it and reads the key before entering the sandbox. A
symbolic link planted at the key path is refused
(`attack_planted_symlink_at_key_path_is_rejected`). The fingerprint
is passed to `vauban-web`, which shows it in the mandate dialog.

### 8.4 The Address Filter

The listener accepts a TCP connection only from an address that holds
an open mandate. `vauban-web` announces the address to the proxy when
it issues a mandate; the proxy forgets it when the window ends or the
mandate is revoked. At start, the proxy asks `vauban-access` for the
current list. That list carries addresses and window ends, never a
secret hash.

A connection from any other address is reset before the SSH banner is
sent (`attack_unknown_address_gets_no_banner`). The listener does not
answer a port scan with an SSH identification.

The client is told nothing of why it was turned away. The operator can
read it: a `MandateRefused` line in the audit log gives the address, the
reason (`unknown_address`, `too_many_connections`, `secret_refused`) and
how many times. The first refusal of an address is written at once, the
next ones together, once a minute at most; 128 addresses are followed and
the attempts of the others are counted together
(`attack_a_scan_from_everywhere_is_bounded`). Nothing that was presented is
written. The SQL listener does the same.

The address is also bound to the mandate: a secret presented from an
address other than the one recorded at issuance is refused
(`attack_mandate_from_other_address_is_rejected`), and an
IPv4-mapped IPv6 form of an address does not bypass the comparison
(`attack_mapped_ipv4_does_not_bypass_address_match`).

### 8.5 The Second Hop

The proxy does not connect to the asset. It sends the broker a
connect request with the session token it received from
`vauban-access`. The broker checks that the session exists, that it
belongs to the SSH proxy and that the target is the one of the
session, then opens the socket and passes it over. A structural check
(`check_sftp_no_direct_socket.sh`) verifies that the SFTP code creates
no socket of its own.

On that socket the proxy opens SSH to the asset and compares the host
key with the one pinned for the asset. A mismatch closes both hops
(`attack_target_host_key_mismatch_closes_both_sides`). An asset with
no pinned host key gets no mandate at all.

---

## 9. Access Rule, Approval and Second Factor

### 9.1 A Protocol of Its Own

An access rule lists the protocols it allows. `sftp` is one of them,
next to `ssh`, `rdp` and the industrial protocols. It applies to SSH
assets only. A rule that allows `ssh` does not allow `sftp`
(`attack_ssh_rule_does_not_grant_sftp`), and the SFTP button is shown
only where a rule grants it
(`attack_ssh_rule_does_not_show_sftp_button`). An administrator can
therefore give file transfer without a shell, a shell without file
transfer, or both.

The permission `assets:connect_sftp` gates the feature for a role. It
is granted only when `[ssh.sftp]` is enabled: with the feature off, no
role has it and no button is rendered.

### 9.2 Approval per Protocol

When a rule requires approval, the request names the protocol. An
approval granted for `ssh` does not allow an SFTP mandate
(`attack_ssh_approval_does_not_grant_an_sftp_mandate`), and an
approval granted for `sftp` does not open a terminal
(`attack_sftp_approval_does_not_open_ssh_shell`).

### 9.3 Decision

```mermaid
flowchart TD
    R[Request for a mandate] --> F{"[ssh.sftp] enabled and<br/>assets:connect_sftp?"}
    F -->|no| X1[Refused]
    F -->|yes| T{Fresh TOTP code?}
    T -->|no| X2[Refused]
    T -->|yes| K{"SSH asset with a<br/>pinned host key?"}
    K -->|no| X3["asset_not_ssh /<br/>no_pinned_host_key"]
    K -->|yes| U{"Active rule grants sftp?"}
    U -->|no| X4[not_allowed]
    U -->|yes| P{Rule requires approval?}
    P -->|no| OK[Mandate issued]
    P -->|yes| V{"Valid sftp approval?"}
    V -->|no| X5[approval_required]
    V -->|yes| OK
```

### 9.4 Second Factor

The TOTP code is asked at every issuance, including from a terminal
that was itself opened after a second factor. Issuing a mandate
creates a credential that leaves the browser; the step-up ties that
moment to the person holding the authenticator.

The SFTP client is not asked for a second factor. Most clients
reconnect in the background and open parallel connections, and a
prompt at each would make the protocol unusable. The opening window,
the address binding and the connection limit bound what a copied
secret is worth instead.

---

## 10. Journal and Evidence

### 10.1 An Observer, Not a Filter

```mermaid
flowchart LR
    C[Client channel] --> TC[copy] --> T[Target channel]
    T --> TS[copy] --> C
    TC --> D[Decoder]
    TS --> D
    D --> J[Journal]
    D --> H[Hash per handle]
    H --> J
```

The bridge relays bytes unchanged in both directions. The decoder
reads a copy of each stream. It does not decide what passes, with two
exceptions that both close the connection: a bound that is reached
(§7), and a journal that can no longer be written (§10.5).

The framing of an SFTP packet, a four-byte length, is read by Vauban
code, and the 256 KiB bound is applied before any payload is
buffered (`attack_oversized_length_is_refused_before_any_payload`).
The packet layout is then parsed with the `russh-sftp` crate, pinned
to an exact version and used for parsing only: its client and its
server are not used and it reads from no channel. A packet it does
not recognize gives a journal line with the type and the length, and
the transfer continues, since the bridge does not depend on the
parse.

### 10.2 Format

The journal is `YYYY/MM/<session>/session.sftp.jsonl`, in the format
`sftp-jsonl-v1`: one JSON object per line. The first line is a
header. Every other line is one request, written when its answer
arrives so that it carries the status. Timestamps are UTC. File
content is never written.

```json
{"format":"sftp-jsonl-v1","session_id":"5b0f2a3c-1111-4222-8333-444455556666","started":"2026-11-29T10:05:01.000000Z"}
{"ts":"2026-11-29T10:05:02.100000Z","ch":0,"packet":"SSH_FXP_INIT","version":3,"server_version":3,"status":"SSH_FX_OK"}
{"ts":"2026-11-29T10:05:02.250000Z","ch":0,"packet":"SSH_FXP_OPEN","id":7,"path":"/srv/app/release.tar.gz","pflags":["SSH_FXF_WRITE","SSH_FXF_CREAT","SSH_FXF_TRUNC"],"status":"SSH_FX_OK"}
{"ts":"2026-11-29T10:05:09.800000Z","ch":0,"packet":"SSH_FXP_CLOSE","id":412,"path":"/srv/app/release.tar.gz","kind":"file","reads":0,"writes":405,"bytes_read":0,"bytes_written":13271040,"blake3_written":"9f2c...e1","status":"SSH_FX_OK"}
{"ts":"2026-11-29T10:05:10.050000Z","ch":0,"packet":"SSH_FXP_REMOVE","id":413,"path":"/srv/app/release.old","status":"SSH_FX_PERMISSION_DENIED"}
{"ts":"2026-11-29T10:06:00.000000Z","packet":"VAUBAN_SESSION_END","synthetic":true,"cause":"client_closed","requests":413,"bytes_read":0,"bytes_written":13271040}
```

### 10.3 What Is Written

| Requests | Line content |
|---|---|
| `SSH_FXP_INIT` | Version asked, version answered |
| `SSH_FXP_OPEN`, `SSH_FXP_OPENDIR` | Path, open flags, attributes present, status |
| `SSH_FXP_READ`, `SSH_FXP_WRITE`, `SSH_FXP_READDIR` | No line each: counted, and summarized on the `SSH_FXP_CLOSE` of the handle |
| `SSH_FXP_CLOSE` | Path, kind, counters, bytes read and written, content hash or the reason it is omitted, status |
| `SSH_FXP_REMOVE`, `SSH_FXP_MKDIR`, `SSH_FXP_RMDIR`, `SSH_FXP_STAT`, `SSH_FXP_LSTAT`, `SSH_FXP_SETSTAT`, `SSH_FXP_FSETSTAT`, `SSH_FXP_REALPATH`, `SSH_FXP_READLINK` | Path, attributes present, status |
| `SSH_FXP_RENAME`, `SSH_FXP_SYMLINK` | Both paths, status |
| `SSH_FXP_EXTENDED` | Extension name, paths when the extension is known, status |
| Unrecognized packet | Type, length, direction |
| Lines made by the proxy | Marked `synthetic`: a bound reached, and the end of the session with its cause and totals |

Read and write requests are summarized, not listed: a transfer of one
gigabyte is tens of thousands of requests and one fact. The fact is
on the close line.

### 10.4 Content Hash

For each file handle, the decoder hashes with BLAKE3 the bytes that
were read and the bytes that were written. The hash is exact or
absent. It is written only when the handle was read, or written,
from offset zero to the end in one contiguous pass. Otherwise the
close line names why it is omitted:

| Reason | Case |
|---|---|
| `non_contiguous` | Blocks out of order, a gap, an overlap, a resumed transfer |
| `no_eof` | A read that stopped before the end of the file |
| `failed_write` | A write the target refused |
| `append` | A file opened in append mode: the content before is unknown |
| `not_closed` | The connection ended before the handle was closed |

Clients that pipeline blocks out of order therefore get no hash, not
a wrong one (`attack_out_of_order_blocks_yield_no_hash`,
`attack_out_of_order_answers_yield_no_hash`). A client that reuses a
request identifier still awaiting its answer makes the answers
ambiguous: the handles concerned lose their hash and the displaced
request is written to the journal
(`attack_reused_identifier_on_reads_yields_no_hash`,
`attack_reused_identifier_on_writes_yields_no_hash`).

### 10.5 Durability and Loss of the Journal

The journal is flushed and synchronized to disk once per second, and
at every close line. At most one second of request lines can be lost
in a crash of the host.

A journal that cannot be written stops the transfer. The journal is
the only trace of what was read or removed; a transfer that continued
without it would be unrecorded access. The connection is closed with
the cause `journal_lost` (`attack_unwritable_journal_stops_transfer`).
The supervisor also refuses to start with `[ssh.sftp]` enabled while
SSH recording is disabled.

### 10.6 Integrity

While the journal is written, a BLAKE3 hash runs over its bytes. When
the connection ends, the proxy sends the hash, the size, the number
of lines and the duration to `vauban-audit`, which writes them in
`meta.json` next to the journal. `vauban-audit` is a different
process with a different user: the service that carried the transfer
is not the one that writes its seal.

`vauban-web` reads the seal when it hydrates the recording. A journal
whose bytes no longer match is marked corrupt
(`forged_journal_fails_integrity_check`). Each time it is read, the
journal is compared with what `vauban-audit` said when the session
ended; a changed one is not shown
(`attack_files_and_their_digests_changed_together_are_rejected`). The
seal carries a
`partial` flag when the proxy could not write the journal to its end.

---

## 11. Revocation and Termination

| Event | Effect on the secret | Effect on open connections | Journal cause |
|---|---|---|---|
| Opening window ends | Refused | None | |
| Owner revokes the mandate | Refused | Closed | `mandate_revoked` |
| Supervisor revokes the mandate | Refused | Closed | `mandate_revoked` |
| New mandate for the same user and asset | Previous one refused (`superseded`) | None | |
| Operator terminates the session | None | That connection closed | `terminated` |
| Rule disabled, expired or withdrawn | Refused at the next resolution | Closed at the next re-check, within 30 seconds | `access_revoked` |
| Approval expires | Refused | Closed at the deadline | `deadline` |
| Approval revoked | Refused | Every open session of that user on that asset is terminated, whatever its protocol | `terminated` |
| Connection open for 24 hours with no deadline | None | That connection closed | `terminated` |
| User account deactivated | Mandates revoked (`policy`) | Closed | `mandate_revoked` |
| Asset deleted | Mandates revoked (`policy`) | Closed | `mandate_revoked` |
| Journal cannot be written | None | That connection closed | `journal_lost` |
| Bound reached | None | That connection closed | `bound_exceeded` |
| Proxy stops | None | Closed | `proxy_shutdown` |

Revocation is checked on the two paths that matter: the secret is
refused (`attack_revoked_mandate_is_rejected`) and the connections it
opened are closed (`attack_revoked_mandate_closes_open_connections`).
A user can revoke only their own mandates
(`attack_revoke_of_another_users_mandate_is_rejected`); a supervisor
needs the supervision permission
(`attack_supervision_view_without_permission_is_rejected`).

A revocation can reach the proxy while a connection of the mandate is
still opening: resolved by `vauban-access` a moment earlier, not yet
counted by the proxy. The proxy remembers revoked mandates for as long
as a window can last and refuses to register such a connection
(`attack_connection_opening_during_a_revocation_is_rejected`,
`attack_connection_resolved_before_a_revocation_is_rejected`). A
revocation that `vauban-access` could not record is reported to the
user as a failure, not as a success.

An opening that is given up midway, because the client did not finish
in time or a close was asked, still reports its end and seals the
journal it had leased.

A disabled owner no longer resolves a mandate
(`attack_owner_disabled_after_issuance_is_rejected`), and an asset
whose host key was unpinned after issuance is refused
(`attack_host_key_unpinned_after_issuance_is_rejected`).

---

## 12. Web Surfaces

| Surface | Path | Who | Purpose |
|---|---|---|---|
| SFTP button, asset list | `POST /assets/{uuid}/sftp-mandate` | `assets:connect_sftp` and a rule granting `sftp` | Issue a mandate |
| SFTP button, terminal toolbar | `POST /sessions/terminal/{session_id}/sftp-mandate` | Owner of the terminal session | Issue a mandate for the asset of the session |
| Mandate list | `GET /accounts/sftp-mandates` | Every user for their own; supervisors for all | State, window, address, open connections |
| Revoke | `POST /accounts/sftp-mandates/{uuid}/revoke` | Owner or supervisor | Revoke and close |
| Sessions, recordings, dashboard | Existing pages | Existing permissions | SFTP sessions appear with their own type and filter |
| Journal | `GET /sessions/recordings/{uuid}/journal` | `admin_view` | Read the journal as a table |
| Download | `GET /sessions/recordings/{uuid}/download` | `admin_view` | The raw `session.sftp.jsonl` |

Every state-changing route checks a CSRF token
(`attack_mandate_without_csrf_is_rejected`). A terminal session that
belongs to another user issues nothing
(`attack_mandate_from_foreign_terminal_session_is_rejected`).

The mandate list updates live. The WebSocket carries a signal with no
data; each browser then fetches its own rows over HTTPS, rendered in
its own time zone. A subscriber to another user's channel receives
nothing (`attack_mandate_channel_of_another_user_receives_nothing`).

The journal page renders every value as text. Paths are chosen by a
client and names by a target; neither is trusted
(`attack_path_with_markup_is_rendered_as_text`). A user without
`admin_view` gets the same answer as for a session that does not
exist (`attack_journal_read_by_non_admin_is_rejected`). The page
shows whether the journal matches its seal, and shows a line it
cannot read instead of dropping it.

---

## 13. Stable Codes

### 13.1 Refusal of an Issuance

Returned by `vauban-access` to `vauban-web`, shown to the user as a
message.

| Code | Meaning |
|---|---|
| `not_allowed` | No active rule grants `sftp` to this user for this asset |
| `approval_required` | The rule requires an approval and none is valid for `sftp` |
| `asset_not_ssh` | The asset is not an SSH asset |
| `no_pinned_host_key` | The asset has no pinned SSH host key |
| `bad_request` | Malformed identifier, address or hash |
| `internal` | Database or internal failure; refused |

### 13.2 Refusal of a Resolution

The refusal sent to the proxy has no field. The proxy cannot tell an
unknown secret from a closed window or a wrong address, so it has
nothing to tell the client. `vauban-access` logs the cause.

### 13.3 Cause of the End of a Connection

Written on the last line of the journal and on the session.

| Code | Meaning |
|---|---|
| `client_closed` | The client closed the connection |
| `target_closed` | The asset closed the connection |
| `deadline` | The connection deadline passed |
| `access_revoked` | The periodic re-check was refused |
| `mandate_revoked` | The mandate was revoked |
| `terminated` | An operator closed the session |
| `journal_lost` | The journal could not be written |
| `bound_exceeded` | A bound of the listener or the decoder was reached |
| `target_failed` | The second hop could not be opened or failed |
| `proxy_shutdown` | The proxy is stopping |
| `internal` | Anything else; the connection is closed |

### 13.4 Reason of a Revocation

| Code | Meaning |
|---|---|
| `owner` | Revoked by its holder |
| `supervisor` | Revoked by a supervisor |
| `superseded` | Replaced by a newer mandate for the same user and asset |
| `policy` | Revoked by Vauban: account deactivated, asset deleted |

---

## 14. Architecture Decisions and Limits

### 14.1 Decisions

| Decision | Reason |
|---|---|
| Listener inside `vauban-proxy-ssh` | The service already holds SSH to assets, the vault path and the recording path. No new process, no new pipe. |
| Bearer mandate, not the user password | The user password must not be stored in an SFTP client; a mandate is short-lived, scoped to one asset and revocable. |
| Second factor at issuance only | SFTP clients reconnect and parallelize; see §9.4. |
| Two clocks | A short secret and a long transfer; see §6. |
| `sftp` as its own protocol and session type | File transfer and shell are different privileges and different evidence. |
| Observer decoder, exact-or-absent hash | A recorder that alters or blocks traffic becomes a second SFTP implementation to trust; a hash that may be wrong is worse than none. |
| Journal loss stops the transfer | Unrecorded access is the failure a bastion exists to prevent. |
| Address filter with reset | The port gives nothing to a scanner, and a stolen secret is useless from elsewhere. |

The reasoning behind the first four is recorded in
[ADR 011](../adr/011-sftp-mandate.md).

### 14.2 Benefits

No asset credential leaves Vauban. No direct route from workstation
to asset is needed. Every file operation is attributed to a user, an
asset, a mandate and an approval. The user's workflow is unchanged
beyond pasting a secret.

### 14.3 Limits

These are limits of the design as shipped. None is hidden behind a
setting.

**The mandate is a bearer secret.** Whoever holds it, at the announced
address, during the opening window, is the user. The window, the
address binding and the two-connection limit bound the damage; they
do not remove it. Users must treat the secret as a password.

**Address filter and NAT.** The address recorded is the one
`vauban-web` sees. Two workstations behind the same NAT gateway share
it, so the filter does not separate them. Conversely, a user whose
browser and SFTP client leave through different addresses (a proxy
for HTTPS, a direct route for SSH) is refused. The global client
address list of the web interface is not applied to the SFTP
listener; the mandate address is the filter.

**A compromised `vauban-proxy-ssh`.** The proxy sees the secrets of
the clients that present themselves and the decrypted credential of
the assets they reach, for the time of a connection. That is what it
handles, and it stays true.

It cannot fabricate a session token. Since crates 0.9.65 the token is
signed by `vauban-access` (Ed25519 and ML-DSA-65) and the proxy holds
the verifying key only. A token it builds and signs with a key of its
own is refused by the broker (`attack_proxy_forged_token_is_rejected`,
`attack_proxy_forged_token_is_rejected_by_the_dispatcher`), and a
valid token for another proxy's target is refused before it is read
(`attack_token_for_other_proxy_is_rejected`). The supervisor holds
the issuer key, to hand it to `vauban-access` at each restart: it is
the trust base. See
[AccessGuard Architecture 1.1](Vauban_AccessGuard_Architecture_EN(1.1).md)
§6.5.

**Restart coupling.** `vauban-proxy-ssh` and `vauban-web` restart
together. A restart of either closes the open transfers, with the
cause `proxy_shutdown` when the proxy has time to write it. Mandates
survive, since they are rows in the database, and the proxy reloads
the announced addresses at start.

**Connections per user.** The limit of two connections is per
mandate. A new mandate for the same asset revokes the previous secret
and leaves its open connections alone, so a user who issues mandates
one after the other, with a TOTP code each time, accumulates
connections. The process-wide bound of 256 connections is the only
ceiling. An operator sees them in the session list and can terminate
them.

**Hash coverage.** The content hash exists only for a contiguous pass
from the first byte to the last. Resumed transfers, parallel segment
downloads and appends have none. The journal still records the paths,
sizes and statuses.

**What the target account can do.** Vauban bridges the `sftp`
subsystem of the asset account. It does not restrict paths: the
account sees what its file permissions allow. Restricting an account
to a directory is done on the asset (a chroot or a forced command in
`authorized_keys`).

**Request-time second factor.** The TOTP step-up protects issuance.
An access request for approval follows the generic request flow and
its own MFA setting.

### 14.4 Not in This Release

SCP, `rsync` over SSH, public key authentication on the first hop,
path allow-lists, content inspection, and a web file browser are not
part of this release.

---

## 15. Test Pyramid

Each layer exists for every crate the feature touches. Tests that
play an attacker are named `attack_*`, `forged_*` or `*_is_rejected`,
and each security statement of this document names the one that
carries it.

| Layer | What it covers | Where |
|---|---|---|
| Unit | Secret shape and hash, canonical addresses, window and deadline arithmetic, each packet of the catalog, journal lines, content hash, journal reader | `shared`, `vauban-access`, `vauban-proxy-ssh`, `vauban-web` |
| Invariants | Limits table pinned, message variants appended, wiring of the proxy, no socket created by SFTP code, session-type sites enumerated, documentation hygiene | Pin tests and `check_*.sh` scripts |
| Property | Arbitrary bytes through the framing and the parser never panic and never allocate from a declared length; arbitrary journals always render; address forms compare consistently | `proptest` in `shared`, `vauban-proxy-ssh`, `vauban-web` |
| Battle | Concurrent connections against the per-address and per-mandate bounds, resolution floods, journal under load, concurrent issuance for one user and asset | `vauban-access`, `vauban-proxy-ssh`, `vauban-supervisor` |
| End to end | A real SSH client against the listener and a real SFTP server as the target: upload, download, rename, removal, deadline, revocation, host key mismatch; and the web flow from the SFTP button to the mandate list | `vauban-proxy-ssh` integration tests, `vauban-web` integration tests |
| Runbook | Acceptance on a live FreeBSD instance with FileZilla, WinSCP and OpenSSH | [SFTP smoke test](../runbooks/sftp_mandate_smoke_test.md) |

One end-to-end test runs the OpenSSH `sftp` command against the
listener as a user would: it logs in with a mandate secret at the
password prompt and lists a directory. It runs wherever the binary
exists. Real clients ask for the method "none" before they send the
password; the listener refuses that probe without counting it against
the one password attempt (`none_probe_then_the_secret_is_accepted`,
`attack_none_probe_does_not_grant_a_second_password_attempt`).
