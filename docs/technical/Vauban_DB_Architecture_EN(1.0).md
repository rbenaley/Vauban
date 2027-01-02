# Vauban SQL Access Architecture

**Version:** 1.0  
**Date:** 19 December 2026  
**Author:** Richard Ben Aleya

> This document describes SQL access for native clients (DBeaver,
> DataGrip, `psql`, `mysql`, `mariadb`), introduced with crates
> **0.9.65**. It is written for a security architect, an auditor or
> an integrator who knows SSH, TLS and SQL and is new to Vauban. It
> answers four questions without opening the code: who holds which
> secret, what can reach the database, what is recorded, and what
> cuts a connection.
>
> Related: the decision record
> [ADR 012](../adr/012-db-mandate.md), the
> [SQL user guide](../user/Vauban_DB_User_Guide_EN.md) and the
> [smoke test runbook](../runbooks/db_mandate_smoke_test.md).

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Architecture Overview](#2-architecture-overview)
3. [Mandate, Tunnel, Channel, Connection](#3-mandate-tunnel-channel-connection)
4. [Who Holds What](#4-who-holds-what)
5. [Three Routes to the Engine](#5-three-routes-to-the-engine)
6. [Life of a Connection](#6-life-of-a-connection)
7. [The Two Clocks](#7-the-two-clocks)
8. [The Engines](#8-the-engines)
9. [Process, IPC and Confinement](#9-process-ipc-and-confinement)
10. [Access Rule, Approval and Second Factor](#10-access-rule-approval-and-second-factor)
11. [Journal and Evidence](#11-journal-and-evidence)
12. [Revocation, Termination and Restart](#12-revocation-termination-and-restart)
13. [Stable Codes](#13-stable-codes)
14. [Limits](#14-limits)
15. [Test Pyramid](#15-test-pyramid)
16. [Diagnosis](#16-diagnosis)

---

## 1. Introduction

### 1.1 Background

Developers and database administrators work with a SQL client on
their workstation. Without a path through the bastion they need a
network route to the database and a copy of its password, in a
client profile that outlives every review of access. Both defeat the
purpose of a bastion.

SQL access closes that gap. The user keeps the client they know. The
client opens an SSH tunnel to Vauban, not to the database. Vauban
authenticates the user, opens the connection to the database with
the credential it holds in its vault, relays the SQL conversation,
and writes a journal of every statement.

### 1.2 An example

Ada is a developer. At 9:00 she opens the asset list, clicks **SQL
access** on the row of `orders-db`, and types a code from her
authenticator app. Vauban shows a password, once. She pastes it in
the SSH tab of her client and connects.

Her client opens one SSH tunnel and, inside it, one SQL connection
per console. She opens two consoles: two SQL connections, two
journals. At 11:00 she closes one console. The other goes on, and
so does the tunnel. She opens a third console at 11:30 without a new
code: the tunnel is still hers, and Vauban checks her rights again
for that connection. When she quits the client the tunnel closes and
the remaining connections end.

The password she pasted stopped opening tunnels at 9:15. It never
was a database password, and the database password never left
Vauban.

### 1.3 Vocabulary

| Term | Meaning |
|---|---|
| **Engine** | The database server: MySQL, MariaDB or PostgreSQL |
| **Asset** | The engine as Vauban knows it: an address, a SQL role, a route |
| **SQL role** | The account Vauban signs in with on the engine. One per asset |
| **Mandate** | The right to open tunnels to one asset for a short time, given after a second factor. The interface calls it **SQL access** |
| **Secret** | The short-lived secret displayed once that authenticates the tunnel. Prefix `vbd_` |
| **Tunnel** | One SSH connection from the workstation to Vauban. Called *transport* in the code |
| **Channel** | One `direct-tcpip` channel inside a tunnel. It carries one SQL connection |
| **SQL connection** | One session on the engine, with one journal. Called *session* in the web interface |
| **Gateway** | An SSH asset through which Vauban reaches an engine that it cannot reach directly |
| **Journal** | The recording of a SQL connection: one line per statement |

A console, a channel and a SQL connection are not the same thing: a
client may open several connections for one console, and it opens a
separate one to cancel a statement.

---

## 2. Architecture Overview

SQL access is served by a process of its own, `vauban-proxy-db`. It
is not a second port of the SSH proxy: it speaks the protocols of
the engines, holds the state of each SQL connection and writes its
journal.

```mermaid
flowchart LR
    Client[SQL client] -->|SSH, user vauban, secret| ProxyDb[vauban-proxy-db]
    Browser[Browser] -->|TOTP| Web[vauban-web]
    Web -->|secret displayed once| Browser
    Web --> Access[vauban-access]
    Web -->|address of the mandate, revocation| ProxyDb
    ProxyDb -->|resolve secret, authorize connection| Access
    ProxyDb -->|socket request| Supervisor[vauban-supervisor]
    ProxyDb -->|decrypt credential| Vault[vauban-vault]
    ProxyDb -->|verified TLS| Engine[SQL engine]
    ProxyDb -->|SSH, verified host key| Gateway[SSH gateway]
    Gateway --> Engine
    ProxyDb -->|seal of the journal| Audit[vauban-audit]
```

| Process | Role in SQL access |
|---|---|
| `vauban-web` | Checks the second factor, shows the secret once, lists and revokes mandates, shows journals |
| `vauban-access` | Owns the decision: stores mandates, resolves a secret into a tunnel, authorizes each SQL connection, signs the token that lets the proxy ask for a socket |
| `vauban-proxy-db` | SSH listener, protocol adapters, TLS to the engine, journal |
| `vauban-supervisor` | Binds the listener, opens every outgoing socket, leases every journal file |
| `vauban-vault` | Decrypts the credential of the SQL role and of the gateway for the proxy |
| `vauban-audit` | Signs the audit events, writes the seal of each journal |

`vauban-proxy-db` is not `vauban-db`. The first is the proxy
described here. The second is the library through which Vauban
reaches **its own** PostgreSQL database, configured in `[database]`.
The two share nothing.

---

## 3. Mandate, Tunnel, Channel, Connection

Four objects, each with its own life.

```mermaid
flowchart TD
    M[Mandate: user, asset, engine, address, window] --> T1[Tunnel]
    M --> T2[Tunnel]
    T1 --> C1[Channel = SQL connection + journal]
    T1 --> C2[Channel = SQL connection + journal]
    T2 --> C3[Channel = SQL connection + journal]
```

**Mandate.** Created by `vauban-web` after a TOTP check and stored
by `vauban-access`. It names the user, the asset, the engine, the
address the request came from, the revision of the route of the
asset, and a window (15 minutes by default, `max_mandate_minutes`).
During the window its secret opens tunnels. Vauban stores the
SHA3-256 of the secret and eight characters for display, never the
secret.

**Tunnel.** One SSH connection authenticated with the secret, as
user `vauban`, from the address of the mandate. A mandate holds a
bounded number of tunnels at once (`max_transports_per_mandate`,
4 by default). A tunnel has an absolute deadline fixed when it
opens, and is closed after `transport_idle_minutes` without a SQL
connection. Opening a channel never moves the deadline.

**Channel.** The only thing a tunnel carries is `direct-tcpip`
channels. A session channel, a shell, a subsystem, a remote
forwarding and an agent are refused. The address and the port the
client asks for are ignored: the destination is the asset of the
mandate. A tunnel carries a bounded number of channels at once
(`max_channels_per_transport`, 16 by default).

**SQL connection.** One per channel: one row in the session list,
one connection to the engine, one journal. Each is authorized by
`vauban-access` when its channel opens, with the rights the user has
at that moment.

A new mandate for the same user, asset and engine replaces the
previous one: the old secret opens no new tunnel. The tunnels it
already opened go on, stay listed and stay revocable.

---

## 4. Who Holds What

| Secret | Held by | Never seen by |
|---|---|---|
| The mandate secret (`vbd_...`) | The user, for its window. Vauban keeps its SHA3-256 | The database, the logs, the journal |
| The password of the SQL role | `vauban-vault`, encrypted at rest; `vauban-proxy-db` in memory for the time of a sign-in | The user, the workstation, `vauban-web` in clear after the asset is saved |
| The credential of the gateway | `vauban-vault`; `vauban-proxy-db` for the time of the SSH hop | The user, the workstation |
| The host key of the SQL listener | `vauban-proxy-db`; the supervisor creates it at the first start | Other proxies |
| The signing key of session tokens | `vauban-access` | Every proxy: they hold a verifying key |
| The signing key of journal seals | `vauban-audit` | `vauban-proxy-db`, `vauban-web` |

**Why the engine sees the role of the asset.** Vauban signs in to
the engine as the SQL role stored with the asset, for every user.
The engine does not know Ada: it sees a connection of that role
from the bastion or from the gateway. Who did what is answered by
Vauban's journal, which is per user, not by the engine's own logs.
A consequence is stated in [§14.1](#141-users-of-one-asset-share-its-sql-role).

**What the client is asked.** The SQL tab of the client targets
`127.0.0.1` through the tunnel with the role of the asset, an empty
SQL password and SSL off. The tunnel is the authentication. A
client that sends a SQL password, another role or another database
is refused before Vauban signs in anywhere.

---

## 5. Three Routes to the Engine

An asset has exactly one route. The choice is a closed list in the
asset form, validated the same way by the web interface, the API,
the database constraints and the IPC contract. There is no fourth
mode and no combination.

```mermaid
flowchart LR
    subgraph direct_tls
      P1[vauban-proxy-db] -->|TLS verified| E1[Engine]
    end
    subgraph ssh_tls
      P2[vauban-proxy-db] -->|SSH| G2[Gateway] -->|TCP| E2[Engine]
      P2 -. TLS verified, end to end .-> E2
    end
    subgraph ssh_loopback
      P3[vauban-proxy-db] -->|SSH| G3[Gateway + engine on its loopback]
    end
```

| Route | Label in the asset form | Path | SQL TLS |
|---|---|---|---|
| `direct_tls` | Direct, verified TLS | The supervisor connects to the engine | Required and verified |
| `ssh_tls` | Through an SSH gateway, verified TLS | The supervisor connects to the gateway; the proxy opens one channel to the engine | Required and verified, from the proxy to the engine, inside the channel |
| `ssh_loopback` | Through an SSH gateway to its own loopback, no SQL TLS | The same; the channel targets `127.0.0.1` or `::1` of the gateway | None. The gateway host is the trust boundary |

Three layers are easy to confuse on the gateway routes:

- the **SSH of the workstation** ends at Vauban's listener and is
  authenticated by the mandate secret;
- the **SSH of the gateway** starts at `vauban-proxy-db`, is
  authenticated by a vault credential, and its host key is the one
  pinned on the gateway asset;
- the **TLS of the engine** starts at `vauban-proxy-db` and ends at
  the engine, through the gateway on `ssh_tls`.

**The loopback of the gateway is not the loopback of the bastion.**
On `ssh_loopback` the asset's hostname is the literal `127.0.0.1` or
`::1`, and it is the gateway's SSH server that interprets it: the
engine listens on the gateway itself. Example: a PostgreSQL bound to
`127.0.0.1:5432` on `gw01.contoso.com`. The broker never connects to
the bastion's own loopback: on a direct route it refuses loopback,
unspecified and link-local addresses and the SQL listener itself,
whatever the asset row says. `allow_loopback_targets` lifts the
loopback refusal for development only and never dispenses with TLS.

**TLS verification.** The chain, the dates and the expected name
(`TLS server name` of the asset, a DNS name or an address) are
verified. Two sources of trust anchors:

- the operator bundle `[ssh.database].ca_cert_file`, added to the
  public roots, read before confinement;
- the **Private CA** of the asset, which replaces every other root
  for that asset.

The optional **Certificate pin** (SHA-256 of the leaf certificate)
is an additional condition, never a substitute for the chain and
the name. Nothing is learned from the certificate presented.

**No fallback.** A wrong host key, certificate, name, CA or pin, a
TLS the engine does not offer, a channel the gateway refuses: the
opening stops with a code. Nothing is retried in another mode, and
nothing is tried in clear. The password of the role is not even
decrypted when the engine was not verified.

**Rotation.** Changing the destination, the role, the gateway or a
trust anchor increments the route revision of the asset in the same
transaction. Mandates and tunnels issued for an earlier revision
open no new connection. A server certificate renewed under the same
CA and name needs no action; with a pin, the pin must be updated
first. The operator bundle is read again at each start of the proxy.

**The stored secret when the asset changes.** A new name, hostname,
address or port keeps the password of the role: the TLS name, the CA
and the pin stay, and the proxy checks them before it signs in. The
same holds for the SQL assets behind a gateway that moves: the pinned
host key of the gateway is checked first. The TLS name, the CA, the
pin, the route mode and the gateway are what the server is recognized
by. Changing one of them while a password is stored asks for a
confirmation: the box of the form, or `confirm_route_change: true` on
the API (409 without it). The audit line of the change then lists the
fields in `secret_kept_over`. Sending the password again needs no
confirmation. A provisioning key never keeps the secret of an asset it
redirects.

### 5.1 Testing a route

The page of a SQL asset has a **Test connection** button, for an
administrator who has just created or changed the asset. It tests
the asset as it is saved.

```mermaid
sequenceDiagram
    participant B as Administrator
    participant W as vauban-web
    participant A as vauban-access
    participant P as vauban-proxy-db
    participant E as Engine

    B->>W: Test connection (assets:manage, CSRF)
    W->>A: authorize a test of this asset
    A-->>W: route, role, signed token (30 s)
    W->>P: test, with that answer as it came
    P->>E: the route, verified TLS, sign-in of the role
    P->>E: goodbye
    P-->>W: nothing, or the code of what refused
    W-->>B: "Connection succeeded", or a sentence and the code
```

The test opens the route exactly as a SQL connection would (the
gateway hop, the verified TLS, the sign-in with the vault
credential) and closes. It runs no statement, creates no session
and writes no journal. It needs no mandate and no access rule: an
administrator tests an asset before anyone is granted it.

- `vauban-access` decides again that the caller manages assets, from
  the row of the user, and signs the token for the stored
  destination only. `vauban-web` relays the answer; it cannot ask
  the supervisor for a SQL destination itself.
- The SQL proxy cannot start a test: the verb is refused from its
  pipe. What a compromised proxy can obtain is unchanged
  ([§14.3](#143-what-a-compromised-proxy-sees)).
- At most four tests run at once, each bounded to 30 seconds.
- A failure is shown as one of the codes of [§13](#13-stable-codes)
  with a sentence. A test does not replace the first real
  connection: it proves the route and the credential, not the
  rights of the role on its data.

---

## 6. Life of a Connection

```mermaid
sequenceDiagram
    participant C as SQL client
    participant P as vauban-proxy-db
    participant A as vauban-access
    participant S as vauban-supervisor
    participant V as vauban-vault
    participant E as Engine
    participant U as vauban-audit

    Note over C,P: Tunnel
    C->>P: SSH, user vauban, secret
    P->>A: resolve SHA3-256 of the secret, peer address
    A-->>P: tunnel identifier, deadline
    Note over C,P: One SQL connection
    C->>P: direct-tcpip (address ignored)
    P->>A: authorize a connection on this tunnel
    A-->>P: route, role, session deadline, signed token
    P->>S: socket request with the token
    S-->>P: connected socket (descriptor)
    P->>E: TLS, verified (not on ssh_loopback)
    P->>S: journal file request
    S-->>P: journal file (descriptor)
    P->>V: decrypt the credential of the role
    P->>E: sign in as the role of the asset
    P-->>C: authentication done
    loop every statement
        C->>P: statement
        P->>E: statement
        E-->>P: result
        P-->>C: result
        P->>P: journal line (masked text, outcome)
    end
    C->>P: close
    P->>U: seal of the journal
```

In order:

1. **Authentication of the tunnel.** The proxy hashes the secret and
   asks `vauban-access`. The secret must exist, be inside its
   window, and come from the address of the mandate. A secret with
   another prefix fails on its shape before any lookup.
2. **Channel.** The channel is accepted, then judged: an engine
   whose server speaks first (MySQL) needs the route before the
   client has said anything; PostgreSQL clients speak first, and
   their first message tells an ordinary connection from a
   cancellation.
3. **Authorization.** `vauban-access` checks the rights of the user
   on the asset for that engine now, the route and its revision, and
   the quotas. It returns the route and a token it signed.
4. **Route.** The proxy presents the token to the supervisor, which
   verifies it and returns a connected socket. The proxy cannot name
   a destination: the token does. Then the gateway hop and the TLS
   of the engine, as the route says.
5. **Journal.** The journal file is leased before the client gets
   its first answer. No journal, no connection.
6. **Sign-in.** The proxy decrypts the credential and signs in with
   the method the engine asks for.
7. **Relay.** Statements and results travel as a stream. The proxy
   keeps no result. It writes one journal line per statement.
8. **End.** Whoever closes, the journal gets its last line, is
   synchronized and sealed, and the session row is closed with the
   cause.

A refusal at any step ends that channel only. The tunnel and the
other connections go on.

---

## 7. The Two Clocks

**The window of the mandate** answers "until when can this secret
open a tunnel?". 15 minutes by default, up to 24 hours, never
longer than the approval that granted the access.

**The life of what is open** answers "until when does this
continue?". A tunnel lives until its deadline or its idle limit. A
SQL connection lives within the session duration of the access
rule.

A tunnel opened at 9:00 is still good at 11:00 for a new console:
no new code is asked, and the rights are checked again when the
channel opens. If the client loses the tunnel at 11:00 (sleep,
network change) and tries to open a new one, the secret of 9:00
opens nothing: a new mandate is needed. Vauban does not promise a
transparent reconnection.

---

## 8. The Engines

One adapter per protocol. An adapter is a server to the client and
a client of the engine. Framing, bounds and state machines are
Vauban code: the length of a message is read and bounded before a
byte is parsed, and a parse error ends the connection cleanly.

### 8.1 PostgreSQL

- **First hop.** The start-up message must name the role and the
  database of the asset. A short list of parameters is accepted;
  `replication` and `options` are refused. A request for SSL or GSS
  encryption is answered "no".
- **Second hop.** TLS is requested from the engine and verified,
  then SCRAM-SHA-256 (the proof of the server is required), MD5 or
  clear-text password as the engine asks. An engine error reaches
  the client as its SQLSTATE only.
- **Cancellation.** The client receives a key pair made by the
  proxy, never the engine's. A cancel request is honored when its
  pair belongs to a live connection of the same user on the same
  asset. It is authorized by `vauban-access`, without a session row
  of its own, and written as a `cancel` line in the journal of the
  connection it stops.
- **Tracked.** Simple and extended protocol, errors up to the next
  synchronization point, `COPY` in both directions with its byte
  count and BLAKE3, transaction state as the engine reports it.

### 8.2 MySQL and MariaDB

MariaDB assets are MySQL assets and are served by the same adapter.

- **First hop.** The server speaks first, so the route is opened
  before the client says anything. The client is greeted with the
  version of the engine, a connection identifier of the proxy, and
  a fixed set of capabilities: the ones both the engine and the
  proxy serve. TLS, compression, `LOCAL INFILE`, connection
  attributes, session tracking, the newer end-of-result framing,
  query attributes and the MariaDB extensions are not offered, so
  every answer has one shape.
- **Second hop.** TLS is requested with the capabilities the
  connection will have, and verified. Sign-in by
  `mysql_native_password` or `caching_sha2_password`. The password
  travels in clear only inside verified TLS; on `ssh_loopback` it is
  encrypted with the RSA key of the engine.
- **Commands.** A closed list is forwarded: queries, the prepared
  statement commands, ping, statistics, database change, option and
  connection reset, quit. A change
  of user, replication, a kill by number, a shutdown and anything
  else are answered by the proxy; the connection goes on. A request
  of the engine to read a local file ends the connection.
- **Cancellation.** Clients cancel by opening a second connection
  and sending `KILL QUERY` with a connection identifier. The
  identifier the client was given is the proxy's. `KILL` with a
  literal identifier is rewritten for the engine when that
  identifier belongs to a connection of the same user on the same
  asset, and answered "unknown thread" otherwise.
- **Tracked.** Text and binary protocol, prepared statements named
  at each step, transaction state from the status flags of the
  engine.

### 8.3 What qualifies an engine

| Engine | Version run | Clients run | Routes |
|---|---|---|---|
| PostgreSQL | 18 | `psql`, through OpenSSH; TablePlus, with its own SSH tunnel | All three with `psql` |
| MySQL | 8.4 | `mysql`, through OpenSSH | All three |
| MariaDB | 11.4 | `mariadb`, through OpenSSH | All three |

Other versions and graphical clients are in [§14.6](#146-not-qualified).

---

## 9. Process, IPC and Confinement

### 9.1 The process

`vauban-proxy-db` runs under its own account (`vb-db`, UID and GID
911 in the package) and is started by the supervisor only when
`[ssh.database].enabled` is true. Disabled, nothing is bound, no
host key is created, no child is started, and the interface shows
no SQL button.

Enabled, the supervisor refuses to start unless: `[services.proxy_db]`
exists, the host key path is set and distinct from the other
listeners', every value is within its bounds, `[recording]` has both
`enabled = true` and `database = true`, the bind address conflicts
with no other active listener, and the CA bundle, if named, is a
readable and valid PEM file.

On FreeBSD the process enters Capsicum capability mode after its
start-up. From then on it can open no file and no socket by name.

### 9.2 Pipes

| From | To | What travels |
|---|---|---|
| `vauban-web` | `vauban-proxy-db` | The address a mandate was issued to and its window; the revocation of a mandate; the order to close one SQL connection; the test of a route ([§5.1](#51-testing-a-route)). Back: readiness, tunnels opened and closed, connections opened, recorded and closed, the outcome of a test |
| `vauban-proxy-db` | `vauban-access` | Resolve a secret; authorize a connection or a cancellation; record that a tunnel ended; close what a previous life of the proxy left open |
| `vauban-proxy-db` | `vauban-vault` | Decrypt a credential, in the credentials domain only |
| `vauban-proxy-db` | `vauban-audit` | Audit events; the seal of a journal |

No SQL byte travels on these pipes. Every request carries an
identifier and its answer is matched to it; an answer that comes
late, twice or for nobody is dropped; no answer in time reads as a
refusal.

### 9.3 Descriptors the supervisor passes

A confined process receives its resources as open descriptors.

| Descriptor | When | Guard |
|---|---|---|
| The listening socket | At start | Bound by the supervisor before privileges are dropped |
| The host key | At start | Read-only; the file is created by the supervisor at the first start |
| The CA bundle | At each start of the proxy | Read-only, opened again each time, so a rotated file is read. When a bundle is configured the proxy refuses to start without its descriptor or with an invalid file: a bundle that cannot be read is never replaced by the public roots |
| An outgoing socket, to an engine or a gateway | For each SQL connection | The request carries a token signed by `vauban-access` naming the destination; the supervisor verifies the signature and refuses the bastion's own addresses and the SQL listener |
| A journal file | For each SQL connection | Created new, for the owner session only, under the recording root; never an existing file |

The proxy cannot choose a destination and cannot open a journal of
another session. Each descriptor answer is paired with its request;
a success without a descriptor poisons the exchange and the process
exits in error rather than guess.

### 9.4 Start, stop, restart

| Transition | Other services | Statements running | Descriptors | Mandates | Journals |
|---|---|---|---|---|---|
| Start | Unaffected | None | Listener and bundle received | Addresses of the live mandates are read from `vauban-access` before the listener accepts | None |
| Ordered stop | Unaffected | Cut; outcome unknown unless the engine confirmed | Closed | Kept | Last line written, synchronized, sealed |
| Crash | `vauban-web` and the proxies linked to it restart ([§14.4](#144-restart-coupling)) | Cut | Closed by the kernel | Kept | Left without a last line: marked incomplete |
| Restart | As above | None survive | New ones | Tunnels and connections the previous life left open are closed in `vauban-access` before the listener is ready; a still-valid secret can open a new tunnel | New connections, new journals |

A proxy that is not ready is announced as not ready: the interface
shows **SQL access unavailable** instead of the button. A journal
that lost its end is never presented as complete.

---

## 10. Access Rule, Approval and Second Factor

`mysql` and `postgres` are two protocols of access rules, distinct
from each other and from `ssh` and `sftp`. In a rule they are the
boxes **DB - MySQL / MariaDB (SQL clients)** and **DB - PostgreSQL (SQL
clients)**. A rule that allows one does not allow the other, and an
approval given for one is not an approval for the other. The
permissions are `assets:connect_mysql` and `assets:connect_postgres`.

When a rule requires approval, the user requests access for that
engine; the mandate window never outlives the approval.

A TOTP code is asked for every mandate. There is no mandate without
a second factor and no way to reuse a code.

Rights are checked at three moments: when the mandate is issued,
when each SQL connection opens, and every 30 seconds while it is
open. An authority that does not answer is a refusal; after three
consecutive failures of the periodic check the connection is
terminated.

---

## 11. Journal and Evidence

### 11.1 What a journal is

One file per SQL connection, `session.postgres.jsonl` or
`session.mysql.jsonl`, under the recording root in a directory
`YYYY/MM/<session id>/`, next to a `meta.json` written by
`vauban-audit`. One JSON object per line.

| Line | Fields |
|---|---|
| Header (first) | `format` (`postgres-jsonl-v1`, `mysql-jsonl-v1`), `engine`, `route`, `session_id`, `transport_id`, `mandate_id`, `user_id`, `asset_id`, `role`, `database`, `started` |
| Statement | `seq`, `ts`, `kind` (`query`, `prepare`, `bind`, `describe`, `execute`, `close`, `copy`, `other`), `sql` or `sql_omitted`, `statement`, `duration_us`, `status`, `code` (SQLSTATE), `rows`; for a copy, `direction` (`in`, `out`), `bytes` and its BLAKE3 |
| Transaction | `seq`, `ts`, `kind: "tx"`, `event` (`begin`, `commit`, `rollback`, `unknown`), `after_seq` |
| Cancellation | `kind: "cancel"`, in the journal of the connection it targets |
| Bound reached | `synthetic: true`, `bound` (`line_size`, `journal_size`) |
| End (last) | `synthetic: true`, `kind: "end"`, `cause`, `bytes_to_engine`, `bytes_to_client` |

### 11.2 Masking

The journal holds the **shape** of a statement, not its data. Every
string, number and comment is replaced before the text is written:

```text
sent:     SELECT name FROM customers WHERE email = 'ada@contoso.com' AND id = 42
written:  SELECT name FROM customers WHERE email = '?' AND id = ?
```

Each dialect has its own lexer (dollar quoting and nested comments
for PostgreSQL; backticks, backslash escapes and versioned comments
for MySQL). The guard is closed: a text the lexer cannot read with
certainty is not written at all, and the line says why
(`sql_omitted`: `too_long`, `encoding`, `unterminated`,
`ambiguous`). Bound values of prepared statements, result rows and
copied data are never read into the journal. Identifiers (tables,
columns) are kept: they are what a reviewer needs.

### 11.3 A statement that succeeded is not a transaction that committed

```text
{"seq":1,"kind":"tx","event":"begin"}
{"seq":2,"kind":"query","sql":"UPDATE accounts SET balance = ? WHERE id = ?","status":"ok","rows":1}
{"kind":"end","cause":"transport_closed","synthetic":true}
```

The update succeeded. Nothing says it was committed: the tunnel
closed first, and the engine rolled back. The journal records
`commit` and `rollback` only when the engine confirmed them, and
`unknown` when a transaction ended without the proxy seeing how. A
reviewer reads the outcome of a transaction from its `tx` lines,
never from the status of its statements.

### 11.4 Integrity and loss

- A line is at most 16 KiB and is never cut; a journal is at most
  64 MiB. The file is synchronized at least once a second.
- If a line cannot be written, the connection ends with
  `journal_lost`. A SQL connection never continues unrecorded.
- At the end `vauban-audit` writes the BLAKE3 of the file in
  `meta.json`. The journal page recomputes it and says whether the
  file matches its seal.
- A journal without its last line (crash, loss) is marked
  incomplete, in the recording list and on its page.

### 11.5 Reading a journal

**Recordings**, then the journal of a SQL session: filters for
errors, transactions and copies, a search on the masked text, the
integrity banner, and the download of the file. The page is
reserved to the accounts that administer recordings; for anyone
else it does not exist. Retention is the same as for other
recordings.

---

## 12. Revocation, Termination and Restart

| Event | Effect |
|---|---|
| The user or a supervisor **revokes** a mandate | Its tunnels close with their connections, at once |
| A supervisor **terminates** one session | That SQL connection ends; the other consoles and the tunnel go on |
| The rule, the role membership or the approval is withdrawn | The periodic check ends the connections concerned; no new one opens |
| The route of the asset changes | Earlier mandates and tunnels open nothing; open connections are ended by the periodic check |
| The gateway asset is deleted or its key mismatches | The route is invalid; nothing falls back to a direct path |
| The session duration of the rule is reached | The connection ends with `deadline` |
| The tunnel reaches its deadline or idles | The tunnel closes with its connections |

A cut never replays a statement and never resumes a transaction.

---

## 13. Stable Codes

Codes are written to the logs, the audit events and the journal.
The client reads a short message carrying the code, never the text
of the engine or a path.

**End of a SQL connection** (`cause` of the last journal line, and
the sentence in the session list):

| Code | Meaning |
|---|---|
| `client_closed` | The client closed the connection |
| `engine_closed` | The database closed the connection |
| `route_refused` | The route to the database could not be established |
| `engine_refused` | The database connection was refused |
| `deadline` | The maximum duration of the connection was reached |
| `terminated` | The connection was terminated |
| `transport_closed` | The tunnel that carried the connection ended |
| `journal_lost` | The journal of the connection could not be written |
| `internal` | The connection ended on an internal error |
| `gateway_identity_refused` | The gateway did not present its accepted host key: the gateway asset is marked |
| `engine_identity_refused` | The database did not present the accepted certificate (chain, name or pin): the asset is marked |

**End of a tunnel:** `client_closed`, `idle`, `deadline`,
`mandate_revoked`, `bound_exceeded`, `proxy_shutdown`, `proxy_gone`,
`internal`.

**Route:**

| Family | Codes |
|---|---|
| Route | `route_inconsistent`, `route_token_refused`, `route_gateway_credential` |
| Broker | `broker_refused`, `broker_unavailable`, `broker_timeout`, `broker_desynchronised`, `broker_socket` |
| Gateway | `gateway_handshake`, `gateway_invalid_key`, `gateway_authentication_rejected`, `gateway_channel_refused`, `gateway_timeout` |
| TLS | `tls_unknown_issuer`, `tls_name_mismatch`, `tls_pin_mismatch`, `tls_not_valid_now`, `tls_certificate_refused`, `tls_handshake`, `tls_timeout`, `tls_invalid_server_name`, `tls_invalid_asset_ca`, `tls_invalid_operator_bundle`, `tls_invalid_pin`, `tls_configuration` |
| Vault | `vault_not_an_envelope`, `vault_refused`, `vault_unavailable` |

**Route test:** `probe_busy` (four tests already run),
`probe_timeout`, `probe_proxy_unavailable`, `probe_unavailable`,
besides the codes above.

**PostgreSQL:** `pg_not_postgres`, `pg_protocol_version`,
`pg_no_role`, `pg_role_refused`, `pg_database_refused`,
`pg_replication_refused`, `pg_parameter_refused` for the client;
`pg_engine_tls_refused`, `pg_engine_no_password`,
`pg_engine_auth_method`, `pg_engine_scram`, `pg_engine_refused`,
`pg_engine_protocol`, `pg_engine_closed` for the engine.

**MySQL and MariaDB:** `my_protocol`, `my_tls_asked`,
`my_role_refused`, `my_password_sent`, `my_database_refused` for the
client; `my_engine_tls_refused`, `my_engine_no_password`,
`my_engine_auth_method`, `my_engine_refused`,
`my_engine_capabilities`, `my_engine_protocol`, `my_engine_closed`
for the engine.

---

## 14. Limits

These are limits, not defects to be fixed by configuration. An
operator who cannot accept one should not publish the asset
concerned.

### 14.1 Users of one asset share its SQL role

The engine sees one role. It lets connections of one account see
and stop each other. Two users connected to the same asset at the
same time can read each other's running statements in the engine's
activity view and stop them with a SQL statement.

What Vauban isolates is the **protocol** cancellation: the stop
button of one user's client cannot reach another user's statement,
and this is tested as an attack. What it does not claim to refuse
is a cancellation written as SQL and run by the engine with the
rights of the shared role. Such a statement is in the journal of
who sent it. There is no per-user database credential and none is
planned. The interface says so when the mandate is issued. Measures:
[ADR 012](../adr/012-db-mandate.md).

### 14.2 The local end of the tunnel

While a tunnel is open, any program running on the workstation
under any account can connect to its local port and reach the
database with the role of the asset, without a password. The tunnel
is the authentication. A shared workstation is not a place to open
one.

### 14.3 What a compromised proxy sees

`vauban-proxy-db` relays SQL in clear and holds the password of a
role during a sign-in. A proxy that is compromised reads the
statements and results of the connections it serves and can ask the
vault to decrypt credentials of assets. It cannot fabricate a token
for a destination `vauban-access` did not authorize, cannot open a
socket or a file by itself, and cannot sign an audit event or a
journal seal.

### 14.4 Restart coupling

`vauban-proxy-db` and `vauban-web` share pipes, as `vauban-web` does
with the other proxies. When the SQL proxy dies, the supervisor
restarts `vauban-web` with it, and through it the proxies linked to
`vauban-web`: the web interface and the terminal sessions of the
bastion are interrupted. The reverse holds. Isolating the SQL proxy
from that group is not done in this version.

### 14.5 Address filter and NAT

A secret opens a tunnel only from the address the mandate was
requested from. Users behind one NAT address share that address:
the filter does not tell them apart, and only the secrecy of the
secret does. A user whose address changes between the browser and
the SQL client (a split VPN) is refused and needs a mandate
requested from the right path.

A mandate bounds the tunnels open at once, not the tunnels opened
over its window: closing and reopening is allowed until the window
ends.

### 14.6 Not qualified

- Graphical clients: TablePlus on macOS was qualified on 20 December
  2026 with crates 0.9.65, with its own SSH tunnel, against
  PostgreSQL. Its journal shows the catalogue queries the client
  sends to draw its tree, each with its values masked. DBeaver,
  DataGrip and MySQL Workbench were not run: the SSH requests they
  send, how they cancel and how they reconnect are unknown until
  they are.
- Engine versions other than those of [§8.3](#83-what-qualifies-an-engine).
- A MariaDB role that uses an authentication plugin other than
  `mysql_native_password` (`ed25519`, PAM, GSSAPI) is refused at
  sign-in with `my_engine_auth_method`.
- Kerberos or certificate authentication to PostgreSQL.
- Latency, memory and descriptor costs are not measured.
- On FreeBSD, crates 0.9.65 were qualified on 20 December 2026 with
  the service enabled, with the native `mysql` and `psql` clients.

### 14.7 Out of this version

Query rewriting or blocking by content, result recording, a
connection pool shared between users, engines other than the three
above, and a per-user database credential.

---

## 15. Test Pyramid

| Level | What | Where |
|---|---|---|
| Unit | Framing and bounds, scrambles, masking (with property tests), journal bounds, KILL parsing, relay state machines | `vauban-proxy-db/src/**` |
| Contract | Frozen indices of the IPC messages and verbs | `shared/tests/db_wire_frozen_test.rs` |
| Component | Listener, channels, quotas, revocation, restart of the process | `vauban-proxy-db/tests/{listener,channel,process}_test.rs` |
| Real engine | A real PostgreSQL, MySQL and MariaDB server, the native client, the three routes, refusals, cancellation, journal content | `vauban-proxy-db/tests/{postgres,mysql}_e2e_test.rs` |
| Whole chain | A real OpenSSH tunnel opened with a mandate secret, the native client on its local end | `vauban-proxy-db/tests/{postgres,mysql}_tunnel_e2e_test.rs` |
| Decision and web | Issuance, rights, quotas, orphans, journal page, retention | `vauban-access`, `vauban-supervisor`, `vauban-web` suites |

Tests whose name starts with `attack_` state what an adversary
tries and what must happen. Tests whose name starts with `limit_`
pin a limit of [§14](#14-limits): they fail if the limit moves.

The real-engine tests return without running on a host that has no
engine installed. They read the engines from
`VAUBAN_TEST_MYSQL_BINDIR` and `VAUBAN_TEST_MARIADB_BINDIR` when
set.

---

## 16. Diagnosis

| Symptom | Look at | Likely cause |
|---|---|---|
| No **SQL access** button on an asset | The rule of the user; `[ssh.database].enabled` | The engine is not ticked in the rule, or the service is off |
| **SQL access unavailable** | Supervisor and `vauban-proxy-db` logs | The proxy is not ready |
| SSH authentication fails | `vauban-proxy-db` log, the mandate list | Window over, mandate replaced or revoked, another source address |
| Tunnel up, SQL connection refused at once | The code in the client message and in the session list | A `tls_*`, `gateway_*` or `*_engine_*` code of [§13](#13-stable-codes) |
| Any of the codes below, without a client | **Test connection** on the page of the asset | The same check, run by Vauban alone |
| `tls_name_mismatch` | **TLS server name** of the asset against the certificate | The name configured is the routing address, not the certificate's name |
| `tls_unknown_issuer` | **Private CA** of the asset; the operator bundle | The CA is missing; an asset CA excludes the bundle and the public roots |
| `pg_role_refused`, `my_role_refused` | The SQL tab of the client | The client names a role other than the asset's |
| `my_password_sent` | The SQL tab of the client | A saved SQL password; it must be empty |
| A journal marked incomplete | The end of the file; the logs at that time | The proxy stopped without closing the connection |

Step-by-step procedures are in the
[smoke test runbook](../runbooks/db_mandate_smoke_test.md). Never
resolve a `tls_*` or `gateway_*` code by removing the check: fix the
anchor, the name or the key.
