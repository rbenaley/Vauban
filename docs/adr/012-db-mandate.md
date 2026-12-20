# ADR 012: SQL access is carried by a mandate, a protocol-aware proxy and three outbound routes

**Status:** Accepted (feasibility partly qualified, see "What is not qualified yet")  
**Date:** 2026-12-18  
**Crate:** 0.9.65  
**Related:**
[ADR 011](011-sftp-mandate.md),
[SFTP Architecture 1.1](../technical/Vauban_SFTP_Architecture_EN(1.1).md),
[ADR 001](001-recording-durability-per-protocol.md)

## Context

Developers reach MySQL, MariaDB and PostgreSQL servers with the client
they already use (DBeaver, DataGrip, `psql`, `mysql`). Those clients
speak the engine's wire protocol to a host and port, most of them
through an SSH tunnel they open themselves. They cannot follow a
browser login.

Vauban must decide who reaches which database, keep the database
credential in its vault, and record what is executed, without a
plaintext TCP path to the engine.

## Decision

1. **A mandate, as for SFTP.** A short-lived secret displayed once
   (`vbd_` and 64 hexadecimal digits) after a fresh TOTP code. The SQL
   client's SSH tab signs in as `vauban` with that secret on a
   dedicated listener. The mandate names the user, the asset and the
   engine; the client chooses none of them.

2. **A process of its own.** `vauban-proxy-db` ends the SQL protocol
   on the client side and opens its own connection to the engine. It
   is not an opaque relay: it holds the protocol state and writes the
   journal.

3. **Three outbound routes, and no other.** `direct_tls` (TCP from the
   bastion, verified TLS), `ssh_tls` (through an SSH asset, verified
   TLS inside the channel), `ssh_loopback` (through an SSH asset, to
   `127.0.0.1` or `::1` of that host, no SQL TLS). No plaintext TCP
   from the bastion, in any profile. No fallback from one route to
   another.

4. **Four objects, two clocks.** Mandate, inbound SSH transport,
   `direct-tcpip` channel, SQL session. The mandate bounds the opening
   of transports; a transport lives as long as a terminal session
   would; each SQL connection is one session with one journal.

5. **Protocols of their own.** `mysql` and `postgres` are access-rule
   protocols and session types, with their own permissions and
   approvals. MariaDB is a `mysql` asset.

6. **Session tokens are signed first.** `vauban-proxy-db` is born a
   verifier: it never holds what issues a token. The signed-token work
   ships before this proxy, in the same release
   ([ADR 013](013-signed-session-tokens.md)).

## Libraries

The proxy plays two roles per engine: a server toward the client, a
client toward the engine. Both run on a stream Vauban already holds (a
brokered descriptor, a TLS session on it, or an SSH channel). A
library that opens its own socket or owns the read loop does not fit.

| Candidate | Role | Verdict |
|---|---|---|
| `postgres-protocol` 0.6 (MIT/Apache-2.0) | Message encoding and parsing, SCRAM-SHA-256 client | **Retained** for the engine side. Works on bytes, opens nothing. Pinned to an exact version |
| `tokio-postgres` 0.7 | Full PostgreSQL client | Rejected: a driver hides the protocol the proxy must relay and record message by message |
| `pgwire` 0.43 | PostgreSQL server framework | Rejected: it owns the connection loop and answers queries through handlers; the proxy relays them |
| `mysql_common` 0.38 (MIT/Apache-2.0) | MySQL packets, capability flags, authentication scrambles | **Not retained** (revised when the MySQL lot was written, see below) |
| `mysql_async` 0.37 | Full MySQL client | Rejected: connects by address, same objection as a driver |
| `opensrv-mysql` 0.7 | MySQL server framework | Rejected: same objection as `pgwire` |

Framing, bounds and state machines are Vauban code, as for SFTP: the
length of a packet is read and bounded before a byte reaches a parsing
crate, and a parse error is a journal line or a clean close, never a
panic. Each retained crate is named in one module per engine.

**Verified when each engine lot started.** `postgres-protocol` is
pinned to `=0.6.13`; it pulls no runtime and no socket type, and
`cargo deny check advisories` passes with it.

`mysql_common` was not taken. What the proxy needs from it is two
scrambles (`mysql_native_password`, `caching_sha2_password`), one RSA
encryption and a list of capability bits. The crate brings its own
SHA-1, SHA-2 and big-number code for them, beside the provider the
process already uses for TLS. The scrambles are a few lines each on
`aws-lc-rs`, tested against the values the MySQL documentation and a
real server give; the RSA encryption (OAEP with SHA-1, the padding
the engine asks for) is `aws-lc-rs` too. The MySQL adapter therefore
has no protocol dependency: one cryptographic provider in the
process, and no parsing code that Vauban did not bound itself.

## First hop: what the client is asked

The client's SQL tab targets `127.0.0.1` through the tunnel, with the
role of the asset, an empty SQL password and SSL off. The tunnel is
the authentication.

- **PostgreSQL.** The proxy reads the startup message, checks that
  the role is the one of the asset, and answers that authentication
  is done. A different role is refused. An `SSLRequest` is answered
  "no"; a client that then insists on TLS is refused with a message.
- **MySQL and MariaDB.** The server speaks first in this protocol,
  so the route is opened before the client has said anything. The
  proxy sends a greeting with the version of the engine, a
  connection identifier of its own and `mysql_native_password`, and
  accepts an empty authentication response only, for the role and
  the database of the asset. It offers a fixed, small set of
  capabilities, the ones both the engine and the proxy serve:
  `CLIENT_SSL`, compression, `LOCAL INFILE`, connection attributes,
  session tracking, the new end-of-result framing, query attributes
  and the MariaDB extensions are not offered, so every answer has
  one shape the proxy follows. MariaDB is served as MySQL.

The second hop authenticates with what the engine asks
(SCRAM-SHA-256, `caching_sha2_password`, `mysql_native_password`),
using the vault credential, independently of the first hop. For
`caching_sha2_password`, when the engine asks for the full
exchange, the password goes in clear only inside verified TLS; on
the `ssh_loopback` route, which has no SQL TLS, it goes encrypted
with the RSA key the engine sends. The TLS request to a MySQL engine
carries the capabilities the connection will have: an engine refuses
a handshake whose two halves disagree.

## Cancellation and users who share a SQL role

Measured on PostgreSQL 18.7, two sessions under the same role, one
running `pg_sleep`:

| Attempt by the other session | Result |
|---|---|
| Read the first session's query in `pg_stat_activity` | Visible |
| `pg_cancel_backend(pid)` | The query is cancelled |
| `pg_terminate_backend(pid)` | The session is closed |
| The same from a `DO` block with `EXECUTE` | The query is cancelled |
| The same from a session under another role | Refused; the query text is hidden |

This is the engine's rule, not a defect: sessions of one role hold the
same rights over each other. MySQL and MariaDB have the same rule for
`KILL` between connections of one account. Measured on MySQL 8.4 and
MariaDB 11.4, two users of one asset through the proxy, one running
`SLEEP`:

| Attempt by the other user | Result |
|---|---|
| Read the first user's statement in `information_schema.PROCESSLIST` | Visible |
| `KILL QUERY` or `KILL` with the identifier the first user's client was given | Answered "unknown thread" by the proxy; the statement goes on |
| `KILL QUERY` with the engine's identifier, as a literal | Answered "unknown thread" by the proxy; the statement goes on |
| The same built by a statement (`PREPARE ... FROM @k`, `EXECUTE`) | The engine stops the statement |

The last row is kept as a test named as a limit, so that a change of
the engines or of the proxy shows.

Two mechanisms must be told apart.

- **Protocol cancellation** (the stop button of a client). PostgreSQL
  sends a `CancelRequest` with a process identifier and a secret key
  on a new connection. The proxy gives each session a key of its own,
  never the engine's, and forwards a cancel only when the key it
  receives belongs to a live session of the same user. MySQL drivers
  open a second connection and send `KILL QUERY` with a connection
  identifier. The proxy gives each session an identifier of its own
  and translates that statement only for a session of the same user.
  **This isolation is Vauban's to enforce and is tested as an
  attack.**
- **Cancellation by a SQL statement** (`pg_cancel_backend`, a `KILL`
  built by dynamic SQL, a stored routine). The engine executes it with
  the rights of the shared role. A proxy cannot refuse it without
  deciding the meaning of arbitrary SQL, which this design excludes.
  **This is a limit, not a guarantee.**

**Decision.** One SQL role per asset. Developers who share an asset
share a role, and the engine lets them see and stop each other's
statements. Where that matters, the administrator creates one asset,
and one SQL role, per person or per team. The journal records the
statement, attributed to the user who sent it. A per-user credential
on one asset is not planned.

Confirmed by the product owner on 2026-12-19, with three
consequences:

- **The limit is said where it is met.** The page that issues a
  mandate tells the user that others connected to the same asset can
  see and stop their statements, and that each statement is recorded
  under the name of its sender. The page of a SQL asset says it to
  its administrator.
- **The administrator is warned when granting.** The forms that
  create and edit an access rule carry a notice next to the SQL
  protocols, and the page of a rule that grants one repeats it: the
  members of the group share the role, and the way to keep users
  apart is an asset with a role of its own. It is a notice, not a
  refusal: sharing a role is the ordinary case of a team database.
- **The exit criterion says what is true.** The plan asked that two
  users who share a role be unable to cancel each other. That cannot
  be promised for a cancellation written in SQL. The criterion is:
  cancellation **by the protocol** is kept to its owner, and tested
  as an attack; cancellation **by a SQL statement** is a limit of the
  engine, recorded and attributed.

## Journal event contract

One file per SQL session: `session.mysql.jsonl` or
`session.postgres.jsonl`, formats `mysql-jsonl-v1` and
`postgres-jsonl-v1`. One JSON object per line, UTC timestamps.

| Line | Fields |
|---|---|
| Header | `format`, `engine`, `route`, `session_id`, `transport_id`, `mandate_id`, `user_id`, `asset_id`, `role`, `database`, `started` |
| Statement | `seq`, `ts`, `kind` (`query`, `prepare`, `execute`, `close`, `copy`, `cancel`, `other`), `sql` (masked text) or `sql_omitted` (reason), `statement` (name or id, when prepared), `duration_us`, `status` (`ok`, `error`, `unknown`), `code` (engine error code), `rows` |
| Transaction | `seq`, `ts`, `kind: "tx"`, `event` (`begin`, `commit`, `rollback`, `unknown`), `after_seq` |
| `COPY` | `direction`, `bytes`, `blake3`; never the data |
| Proxy line | `synthetic: true`, a bound reached, or the end with `cause` and totals |

Rules: an absent field means "not known"; zero means zero. `rows` is
absent when the engine did not report it. A statement that got no
answer before the connection ended has `status: "unknown"`. A
successful `UPDATE` is not a commit: the transaction line says how it
ended, or `unknown`. Bound values, result rows, raw server messages
and `COPY` data are never written. When the masking lexer meets
something it cannot classify, the text is omitted and `sql_omitted`
says why; there is no raw copy as a fallback.

## Threat inventory

| Attacker | Entry | Language joined | Trust anchor | If the input is rewritten |
| --- | --- | --- | --- | --- |
| Host on the listener, or holder of an expired secret | SSH password | SSH | Mandate row: hash, window, address | Refused without detail; no SQL connection is opened |
| Client asking for another destination or role | `direct-tcpip` address, startup role | SSH, MySQL, PostgreSQL | Route and role resolved by `vauban-access` | The address is ignored; another role is refused |
| User cancelling another user's statement by the protocol | `CancelRequest`, `KILL QUERY` on a second connection | PostgreSQL, MySQL | Session key or identifier issued by the proxy, owner of the session | A foreign or stale reference is refused; the other statement goes on |
| Network position on the SSH path | Gateway handshake | SSH | Host key pinned on the SSH asset | Closed before SSH authentication |
| Network position on the SQL path | Engine handshake, TLS | MySQL, PostgreSQL, X.509 | Roots set out of band, expected name, optional pin | Closed before SQL authentication, no second attempt in plaintext |
| Non-conforming client or engine | Frames, options, transfers | SQL wire protocols | Bounded state machine | Clean close or refusal; loss of visibility is said |
| Compromised proxy | Connect request to the broker | bincode IPC | Token signed by `vauban-access`; the proxy holds a public key | A token it builds fails the signature |
| Reader of the journal | JSONL, metadata, HTML | JSON, Askama | Digest kept by `vauban-audit` | A difference is reported; values are rendered as text |

Not in this table, because it is not refused: a process on the
developer's workstation that connects to the local end of the tunnel
(empty SQL password), and a SQL statement that signals another session
of the same role. Both are limits.

## What is not qualified yet

- MySQL and MariaDB: qualified with the native clients (`mysql`,
  `mariadb`) against MySQL 8.4 and MariaDB 11.4 over the three
  routes. Other server versions were not run; a MariaDB server whose
  role uses an authentication plugin other than the two above
  (`ed25519`, PAM, GSSAPI) is refused at sign-in.
- SQL clients: TablePlus on macOS was qualified on 20 December 2026
  with crates 0.9.65, with its own SSH tunnel, against PostgreSQL.
  DBeaver, DataGrip and MySQL Workbench were not run. The sequence of SSH authentication requests they send, the
  local port their tunnel opens, how they cancel and how they
  reconnect are unknown until they are.
- FreeBSD: crates 0.9.65 were qualified on 20 December 2026 with
  the service enabled, with the native `mysql` and `psql` clients.
- Costs: no latency, memory or descriptor measurement yet.

These are exit criteria of the engine lots and of the delivery lot,
on a host that has the engines and the clients.

## Consequences

- No database credential and no Vauban password is stored in a SQL
  client. The client's profile is set once; only the secret changes.
- A developer needs a TOTP device.
- Developers who share an asset share its SQL role, and the engine
  lets them see and stop each other's statements.
- Anything running on the developer's workstation can use an open
  tunnel.
- A restart of `vauban-proxy-db` or of `vauban-web` ends open SQL
  connections; nothing is replayed.
