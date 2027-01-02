# Vauban Privilege Separation Architecture

**Version:** 1.5  
**Date:** 18 December 2026  
**Author:** Richard Ben Aleya

> Supersedes
> [Vauban_Privsep_Architecture_EN(1.4).md](Vauban_Privsep_Architecture_EN(1.4).md).
>
> **1.5 amended 30 December 2026 (no version bump, crates 1.0.0-rc.1):**
> `vauban-web` encrypts MCP secrets with a label naming their asset
> and kind; `vauban-proxy-mcp` has the vault open them (`VaultDecrypt`)
> and compares the label with the visit's asset before it sends or signs
> anything.
>
> **1.5 amended 31 December 2026 (no version bump):** each protocol has its
> own domain in the vault, and every proxy does for its secrets what the MCP
> proxy did ([ADR 016](../adr/016-vault-domain-per-protocol.md)). Accepted
> limit: a compromised proxy can decrypt any secret of its own protocol whose
> ciphertext it holds.
> `TOPOLOGY` is unchanged. See
> [Vauban_MCP_Architecture_EN(1.1).md](Vauban_MCP_Architecture_EN(1.1).md).
>
> **1.5 (crates 0.9.65):** the session token is signed. The supervisor
> draws a hybrid key pair at start (Ed25519 and ML-DSA-65), gives the
> issuer key to `vauban-access` alone and the verifying key to each
> protocol proxy, and verifies with it before it connects. The
> symmetric key and `VAUBAN_SESSION_TOKEN_KEY` are gone. The TCP
> broker serves each target to its own callers only (§4, §5.6.2).
> The token change adds no pipe. See
> [Vauban_AccessGuard_Architecture_EN(1.1).md §6](Vauban_AccessGuard_Architecture_EN(1.1).md#6-cryptographic-session-token-gate).
>
> **1.5 also (crates 0.9.65):** a new optional child,
> `vauban-proxy-db` (uid 911, `vb-db`), serves SQL clients. It is
> started only with `[ssh.database].enabled`, inherits a listening
> socket, its host key and an optional CA bundle, and adds four
> pipes: `web -> proxy-db`, `proxy-db -> access`, `proxy-db -> vault`
> and `proxy-db -> audit`. `TOPOLOGY` has 27 edges. The service
> table, the connection matrix, the brokers, the linked restart
> closure, the accounts and the start-up order below now include it
> and `vauban-proxy-mcp`, which some of them had left out. See §5.8
> and [Vauban_DB_Architecture_EN(1.0).md](Vauban_DB_Architecture_EN(1.0).md).
>
> **1.5 amended 2 January 2027 (no version bump):** each frame carries the
> mark of its pipe, and a pipe that cannot be read any more restarts both of
> its ends (§4.1). A descriptor carries the number of the request it answers
> (§4.4). Every outgoing connection is made beside the supervisor's loop,
> and one rule refuses the bastion and the metadata services for every
> protocol (§5.6.2). All services have the whole heartbeat wait (§7.2).
>
> **1.4 (crates 0.9.64):** `vauban-proxy-ssh` can hold a listening
> socket. With `[ssh.sftp].enabled`, the supervisor binds the SFTP
> listener and opens its Ed25519 host key before it drops privileges,
> and the proxy inherits both descriptors. `TOPOLOGY` is unchanged: no
> pipe was added. The TCP broker guards connect requests of SFTP
> sessions, and the file broker leases `session.sftp.jsonl`. See §5.7
> and [Vauban_SFTP_Architecture_EN(1.1).md](Vauban_SFTP_Architecture_EN(1.1).md).
>
> **1.3 factual repayment (architecture scorecard §9.2 / §10.15):** `TOPOLOGY`
> is **18** pipe pairs (not 14); mailer leaf uid 909 stays **outside** the
> peer mesh; SSH/RDP media write on proxy-owned FDs (`shared::recording_fd`);
> Kerberos KDC is supervisor FD-pass only; web/AccessGuard IPC uses
> `shared::correlated_ipc` (0.9.31).
>
> **1.3 amended 28 August 2026 (no version bump, issue #40):** production
> + privsep boots verify `pkg/privsep_fs_layout.list` before spawn
> (verify-only). Exit 100 remains the recover-and-respawn code; a leaf
> that exits before its first heartbeat is fail-closed (no linked
> restart). See §6.2, §7.4, §7.5, §7.6.
>
> **1.3 amended 4 September 2026 (no version bump, crates 0.9.43):**
> overlapping linked groups are resolved by transitive closure
> (`web` + `proxy-ssh` + `proxy-rdp`). `PipeStore` keeps both ends of
> every live topology pipe for the supervisor's lifetime, including
> after a linked restart. Proxies and `vauban-web` exit 100 on a dead
> peer pipe instead of spinning or running degraded. See §7.5.
>
> **1.3 amended 4 October 2026 (crates 0.9.46):** the hop-2 data pipe
> survives an oversize message (only that relay or tunnel ends). The
> leaf bounds tunnels per client IP and in total, with handshake and
> idle timeouts. It reads `VAUBAN_MCP_REQUIRE_SEAL` and its relay and
> tunnel limits from the supervisor's environment, and web cannot turn
> Mission Seal off. The supervisor resends the tunnel identity on boot
> and every restart before the first heartbeat. The broker refuses
> `web`'s HTTPS port on a local address for MCP targets.
>
> **1.3 amended 3 October 2026 (crates 0.9.45):** hop 2 is no longer
> a listener on the MCP leaf. `TOPOLOGY` has 23 edges: the extra one
> is `Web -> ProxyMcp` with kind `Data` (`VAUBAN_<PEER>_DATA_IPC_*`).
> The leaf enters the sandbox with no listening socket. The public
> `POST /mcp` is served by `vauban-web` on the existing HTTPS port
> and relayed opaquely on that data pipe. A tunnel mode terminates
> an inner TLS session inside the leaf, with an identity the
> supervisor provisions. `[mcp].bind_addr` is obsolete.
>
> **1.3 amended 27 September 2026 (crates 0.9.44):** `vauban-proxy-mcp`
> is a Capsicum leaf (uid 910). It reaches upstream MCP servers only
> through a supervisor-brokered FD. There is no HTTP control plane and no
> free `connect` after sandbox entry. Linked restart closure is
> `{web, proxy_ssh, proxy_rdp, proxy_mcp}`. `[mcp].enabled` stays
> false until an operator turns the leaf on. The sandbox is
> `shared::sandbox` on every OS that ships a backend (FreeBSD
> Capsicum, Linux Landlock+seccomp, OpenBSD pledge); production
> does not boot a no-op backend.
>
> **1.3 amended 23 September 2026 (no version bump):** the process
> sandbox is `shared::sandbox`, not a FreeBSD-only Capsicum call.
> Linux enters Landlock + seccomp-bpf; OpenBSD enters pledge + unveil.
> The no-op backend is macOS and other unsupported OS, and only when
> the profile is `BestEffort`. See §5.4.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Architecture Overview](#2-architecture-overview)
3. [Pipe Topology](#3-pipe-topology)
4. [IPC Protocol](#4-ipc-protocol)
5. [Process Sandboxing](#5-process-sandboxing)
6. [Database Connections](#6-database-connections)
7. [Supervisor and Watchdog](#7-supervisor-and-watchdog)
8. [Supervisor Configuration](#8-supervisor-configuration)
9. [Graceful Restart](#9-graceful-restart)
10. [Startup Sequence](#10-startup-sequence)
11. [Architecture Decisions](#11-architecture-decisions)

---

## 1. Introduction

### 1.1 Background

Vauban is a security bastion (PAM - Privileged Access Management) designed to provide secure access to Corporate/Industrial/Military infrastructure. The initial architecture used gRPC with mTLS for inter-service communication.

### 1.2 Motivation for Change

The decision to migrate to a **privilege separation (privsep)** architecture was driven by:

- **Enhanced Security**: Following the OpenSSH model, each process runs with minimal privileges
- **Maximum Performance**: Unix pipes are faster than network protocols (no serialization overhead, no TLS handshake)
- **Reduced Attack Surface**: No network ports exposed between services
- **Appliance Deployment**: Single-machine deployment on FreeBSD

### 1.3 Inspiration

This architecture is inspired by **OpenSSH's privilege separation model**, which has proven secure and robust for over 20 years. Like OpenSSH, Vauban separates privileged operations into isolated processes that communicate via Unix pipes.

---

## 2. Architecture Overview

### 2.1 Component Overview

Vauban consists of up to 12 processes (the supervisor and 11 children: 7 always started, 4 optional):

| Process | Description | Privileges |
|---------|-------------|------------|
| `vauban-supervisor` | Process manager, watchdog, orchestrator | Root (briefly) |
| `vauban-web` | HTTPS, Web UI, REST API, WebSockets | Unprivileged (uid 907) |
| `vauban-auth` | Authentication, MFA, SSO, LDAP | Unprivileged (uid 904) |
| `vauban-access` | Role-Based Access Control (Casbin) | Unprivileged (uid 903) |
| `vauban-vault` | Secrets management, HSM integration | Unprivileged (uid 902) |
| `vauban-audit` | Audit logging, WORM meta, IACS PCAP media | Unprivileged (uid 901) |
| `vauban-proxy-ssh` | SSH proxy (russh) | Unprivileged (uid 905) |
| `vauban-proxy-rdp` | RDP proxy (IronRDP) | Unprivileged (uid 906) |
| `vauban-proxy-iacs` | IACS / EWS tunnel proxy (russh, per-asset target resolution) | Unprivileged (uid 908) |
| `vauban-mailer` | Sealed SMTP outbox drainer (Capsicum leaf; no peer `TOPOLOGY` edges) | Unprivileged (uid/gid **909**, login `vb-mailer`) |
| `vauban-proxy-mcp` | Model Context Protocol proxy (optional, `[mcp].enabled`) | Unprivileged (uid 910) |
| `vauban-proxy-db` | SQL proxy for native clients: MySQL, MariaDB, PostgreSQL (optional, `[ssh.database].enabled`) | Unprivileged (uid 911) |

`Service::Mailer` wire discriminant is **9** (frozen in
`shared::messages::service_token_discriminants_are_frozen`). The
supervisor spawns mailer in `BACKEND_SERVICES` (before `audit`),
provisions SMTP credentials via `Message::MailerSmtpProvision` before
seal, and brokers outbound SMTP only when
`TcpConnectRequest.target_service == Service::Mailer` passes the
`[mailer]` host/port whitelist. Web retains transactional
`Mailer::queue` / render only.

Production accounts are created by `pkg/+PRE_INSTALL` (`vb-mailer`
909/909). ACLs: read on `/usr/local/etc/vauban` + `vauban.conf` (same
as other leaves); **no** ACL on `recordings/`, `audit/`, `vault/`, or
`certs/`. SMTP secrets never land on disk for the mailer -- they arrive
via pre-seal IPC.

**Related documents:**

- [Vauban_RDP_Architecture_EN(1.0).md](Vauban_RDP_Architecture_EN(1.0).md) -- RDP implementation details (H.264 encoding, WebCodecs, dynamic resolution, security design)
- [Vauban_Vault_Architecture_EN(1.2).md](Vauban_Vault_Architecture_EN(1.2).md) -- Vault secrets management and HSM integration
- [Vauban_IAM_Architecture_EN(1.1).md](Vauban_IAM_Architecture_EN(1.1).md) -- Identity & access management (`vauban-auth`, `vauban-access`, Casbin RBAC, instance-level access rules, JIT)
- [Vauban_AccessGuard_Architecture_EN(1.1).md](Vauban_AccessGuard_Architecture_EN(1.1).md) -- Defense-in-depth RBAC re-check module (`shared::access_guard`) consumed by every proxy on the `proxy-* <-> access` pipes
- [Vauban_Recording_Architecture_EN(1.9).md](Vauban_Recording_Architecture_EN(1.9).md) -- proxy-owned SSH/RDP FD recording + IACS PCAP durability (ADR 001)
- [ADR 001 -- Recording durability](../adr/001-recording-durability-per-protocol.md) -- per-protocol durability contract
- [ADR 002 -- Single-appliance HA](../adr/002-single-appliance-ha-posture.md) -- appliance scope and cold/warm standby
- [ADR 005 -- Capacity envelope](../adr/005-capacity-envelope.md) -- single-appliance sizing (estimated; measured path in runbook)
- [ADR 003 -- Local-first storage](../adr/003-local-first-recording-storage.md) -- local write path; remote async only
- [ADR 004 -- Flat Message enum](../adr/004-flat-message-enum.md) -- retain shared flat IPC `Message`
- [docs/runbooks/ipc_topology_debugging.md](../runbooks/ipc_topology_debugging.md) -- Operational runbook for the IPC topology / RBAC re-check failure mode
- [docs/runbooks/linked_restart_smoke_test.md](../runbooks/linked_restart_smoke_test.md) -- Staging A/B/C after a double `web` kill (crates 0.9.43)
- [docs/runbooks/privsep_fs_layout_smoke_test.md](../runbooks/privsep_fs_layout_smoke_test.md) -- Staging check for the production+privsep FS catalogue gate (issue #40)

### 2.2 Architecture Diagram

```mermaid
flowchart TB
    subgraph supervisor [vauban-supervisor]
        S["Process Manager<br/>Watchdog<br/>Signal Handler"]
    end

    subgraph web_layer [Web Layer - Async with Tokio]
        Web["vauban-web<br/>HTTPS / API / WebSockets"]
    end

    subgraph core_services [Core Services - Synchronous]
        Auth["vauban-auth<br/>MFA / SSO / LDAP"]
        Access["vauban-access<br/>Casbin Engine"]
        Vault["vauban-vault<br/>Secrets / HSM"]
        Audit["vauban-audit<br/>WORM Storage"]
    end

    subgraph proxy_services [Proxy Services - Async with Tokio]
        SSH["vauban-proxy-ssh<br/>russh"]
        RDP["vauban-proxy-rdp<br/>IronRDP"]
        IACS["vauban-proxy-iacs<br/>russh (EWS tunnel)"]
        MCP["vauban-proxy-mcp<br/>JSON-RPC (optional)"]
        SQL["vauban-proxy-db<br/>SQL clients (optional)"]
    end

    subgraph sealed_leaf [Sealed leaf - no peer TOPOLOGY edges]
        Mailer["vauban-mailer<br/>SMTP outbox (uid 909)"]
    end

    subgraph external [External Resources]
        DB[(PostgreSQL)]
        S3[(MinIO/S3)]
        HSM[HSM]
    end

    S --> Web
    S --> Auth
    S --> Access
    S --> Vault
    S --> Audit
    S --> SSH
    S --> RDP
    S --> IACS
    S --> MCP
    S --> SQL
    S --> Mailer

    Web --> DB
    Auth --> DB
    Access --> DB
    Audit --> DB
    Audit --> S3
    Vault --> HSM
```

### 2.3 Minimalist Philosophy

**Only `vauban-web` and the proxy services (`vauban-proxy-ssh`, `vauban-proxy-rdp`, `vauban-proxy-iacs`, `vauban-proxy-mcp`, `vauban-proxy-db`) use Tokio for concurrency** because they handle continuous bidirectional streams with multiple concurrent connections. `vauban-mailer` runs a Tokio runtime for its SMTP client, and `vauban-access` a single-threaded one for its database driver; its IPC loop stays synchronous.

#### Why Proxies Use Tokio

The proxy services are fundamentally different from stateless services:

| Aspect | Stateless Services | Proxy Services |
|--------|-------------------|----------------|
| Pattern | Request/Response | Continuous bidirectional streams |
| Concurrency | 1 request = 1 response | N simultaneous sessions |
| Duration | Milliseconds | Minutes to hours |
| Sync complexity | Simple | Complex state machines |

Additional justifications for async proxies:
- **Pure Rust SSH**: `russh` is 100% Rust (memory-safe) vs `ssh2` which depends on libssh2 (C code)
- **Natural concurrency**: Managing N SSH sessions is natural with `async/await` and `tokio::select!`
- **Better auditability**: Pure Rust code is easier to audit for a security bastion

#### Synchronous Services

The other services (`vauban-supervisor`, `vauban-auth`, `vauban-vault`, `vauban-audit`, and the IPC loop of `vauban-access`) remain **synchronous and minimalist**:

- No async runtime (no Tokio, no async-std)
- Synchronous I/O with `poll(2)` or `kqueue(2)` on FreeBSD
- Minimal dependencies: `shared`, `libc`, `serde`, `tracing`
- Smaller binaries, reduced attack surface
- More predictable behavior for debugging

This applies to: `vauban-auth`, `vauban-access`, `vauban-vault`, `vauban-audit`, `vauban-supervisor`

---

## 3. Pipe Topology

### 3.1 Mesh Architecture

Services communicate directly via Unix pipes in a partial mesh topology. This avoids routing through the supervisor, maximizing performance.

### 3.2 Connection Matrix

| Source | Destination | Purpose |
|--------|-------------|---------|
| `web` | `auth` | User authentication, MFA |
| `web` | `access` | UI permission checks / session mint |
| `web` | `audit` | Audit log queries, critical Ack; back: the digests of a recording, once in the log (`RecordingSealed`) |
| `web` | `vault` | Encrypt asset secrets (`credentials`), never opened by web; an MCP secret is encrypted with the label of its asset |
| `web` | `proxy-ssh` | SSH terminal data (bidirectional) |
| `web` | `proxy-rdp` | RDP session data (bidirectional) |
| `web` | `proxy-iacs` | IACS tunnel open / snapshot / terminate |
| `auth` | `access` | Role verification during auth |
| `auth` | `vault` | LDAP/OIDC credentials |
| `proxy-ssh` | `access` | Defense-in-depth RBAC re-check (`shared::access_guard`, see §3.5) |
| `proxy-ssh` | `vault` | SSH key / password credentials |
| `proxy-ssh` | `audit` | Session meta (`*RecordingStart` / `*RecordingEnd`); **not** media bytes |
| `proxy-rdp` | `access` | Defense-in-depth RBAC re-check (`shared::access_guard`, see §3.5) |
| `proxy-rdp` | `vault` | Windows credentials |
| `proxy-rdp` | `audit` | Session meta (`RdpRecordingStart` / `RdpRecordingEnd`); **not** H.264 bytes |
| `proxy-iacs` | `access` | Defense-in-depth RBAC re-check (`shared::access_guard`, see §3.5) |
| `proxy-iacs` | `audit` | IACS PCAP / ChannelEnd media + session meta |
| `audit` | `vault` | Unseal Ed25519 WORM signing-key seed (`audit` key domain) |
| `web` | `proxy-mcp` | MCP session control: open and terminate, tool cards, signing key, drift acknowledgements |
| `web` | `proxy-mcp` | MCP hop-2 bytes (a second edge, of kind `Data`) |
| `proxy-mcp` | `access` | Defense-in-depth re-check and the Mission Seal decisions |
| `proxy-mcp` | `vault` | The upstream secret and the identity signing key (`Decrypt{credentials}`); the proxy itself refuses one whose label does not name the visit's asset and that kind |
| `proxy-mcp` | `audit` | MCP WORM events (`McpRecordingFinalized` included) |
| `web` | `proxy-db` | Address and window of a SQL mandate, revocation, close of one SQL connection; back: readiness, tunnels and connections opened and closed |
| `proxy-db` | `access` | Resolve a mandate secret; authorize each SQL connection and each cancellation |
| `proxy-db` | `vault` | Credential of the SQL role and of the SSH gateway |
| `proxy-db` | `audit` | Audit events; the seal of a SQL journal; **not** SQL bytes |

**Total: 27 pipe pairs (54 file descriptors)** — pinned by
`vauban-supervisor` `assert_eq!(TOPOLOGY.len(), 27)`. The pipes of an
optional proxy exist whether or not it is started.

`vauban-mailer` (uid **909**) is **not** in `TOPOLOGY`. It only has a
supervisor control channel plus SMTP connect FD-passing (whitelist).

### 3.3 Topology Diagram

```mermaid
flowchart LR
    Web[vauban-web]
    Auth[vauban-auth]
    Access[vauban-access]
    Vault[vauban-vault]
    Audit[vauban-audit]
    SSH[vauban-proxy-ssh]
    RDP[vauban-proxy-rdp]
    IACS[vauban-proxy-iacs]
    MCP[vauban-proxy-mcp]
    SQL[vauban-proxy-db]

    Web ---|pipe| Auth
    Web ---|pipe| Access
    Web ---|pipe| Audit
    Web ---|pipe| Vault
    Web ---|pipe| SSH
    Web ---|pipe| RDP
    Web ---|pipe| IACS

    Auth ---|pipe| Access
    Auth ---|pipe| Vault

    SSH ---|pipe| Access
    SSH ---|pipe| Vault
    SSH ---|pipe| Audit

    RDP ---|pipe| Access
    RDP ---|pipe| Vault
    RDP ---|pipe| Audit

    IACS ---|pipe| Access
    IACS ---|pipe| Audit

    Web ---|"2 pipes"| MCP
    MCP ---|pipe| Access
    MCP ---|pipe| Vault
    MCP ---|pipe| Audit

    Web ---|pipe| SQL
    SQL ---|pipe| Access
    SQL ---|pipe| Vault
    SQL ---|pipe| Audit

    Audit ---|pipe| Vault
```

### 3.4 Pipe Creation

The supervisor creates all pipe pairs **before** forking child processes:

```rust
for conn in TOPOLOGY {
    let (from_channel, to_channel) = IpcChannel::pair()?;
    pipes.insert((conn.from, conn.to), (from_channel, to_channel));
}
```

### 3.5 Shared Defense-in-Depth Gate (`shared::access_guard`)

The `proxy-ssh -> access`, `proxy-rdp -> access`, and
`proxy-iacs -> access` edges in the matrix above are **not** consumed
ad-hoc by each proxy. They are
funneled through a single shared, feature-gated module —
`shared::access_guard` — that every current and future proxy (VNC,
industrial protocols) MUST use to re-check authorization against
`vauban-access` before opening any upstream session, regardless of
any verdict already produced by `vauban-web`.

```mermaid
flowchart LR
    Sup[vauban-supervisor]
    SSH["vauban-proxy-ssh<br/>(uses shared::access_guard)"]
    RDP["vauban-proxy-rdp<br/>(uses shared::access_guard)"]
    IACS["vauban-proxy-iacs<br/>(uses shared::access_guard)"]
    Future["future proxies (VNC, ...)<br/>(uses shared::access_guard)"]
    Acc[vauban-access]

    Sup -->|"VAUBAN_ACCESS_IPC_{READ,WRITE}<br/>per-proxy"| SSH
    Sup -->|"VAUBAN_ACCESS_IPC_{READ,WRITE}<br/>per-proxy"| RDP
    Sup -->|"VAUBAN_ACCESS_IPC_{READ,WRITE}<br/>per-proxy"| IACS
    Sup -->|"VAUBAN_ACCESS_IPC_{READ,WRITE}<br/>per-proxy"| Future
    SSH -->|"AccessRequest::CheckAccessByUuid<br/>(via shared::access_guard / CorrelatedIpcCore)"| Acc
    RDP -->|"AccessRequest::CheckAccessByUuid<br/>(via shared::access_guard / CorrelatedIpcCore)"| Acc
    IACS -->|"AccessRequest::CheckAccessByUuid<br/>(via shared::access_guard / CorrelatedIpcCore)"| Acc
    Future -->|"AccessRequest::CheckAccessByUuid<br/>(via shared::access_guard / CorrelatedIpcCore)"| Acc
```

Key contracts owned by the module:

- **`AccessGuard::from_env(protocol, metrics)`** — fail-closed boot;
  refuses to start the proxy if `VAUBAN_ACCESS_IPC_{READ,WRITE}` are
  missing or invalid.
- **`AccessGuardWiring`** — `#[must_use]` bundle carrying the FDs to
  enrol in Capsicum and the `Arc<AccessGuard>` to share across
  per-session spawns.
- **`AccessGuard::spawn_dispatcher()`** — single background task that
  demultiplexes responses by `request_id` via
  `shared::correlated_ipc::CorrelatedIpcCore` (`try_io` + RAII
  `PendingGuard` GC on success, timeout, cancel, send-error).
- **`AccessGuard::authorize(user_uuid, asset_uuid) -> AccessDecision`**
  — single hot-path entry point. NEVER returns `Result` (no `?`-fail-
  open). Hard 10 s timeout (`RBAC_RECHECK_TIMEOUT`). Increments
  exactly one of four metrics callbacks per call.
- **`AccessDecision`** — 4-variant enum (`Granted | Denied | Timeout |
  BackendError`) with **no `Default` impl** so a forgotten gate cannot
  silently authorize.

The full API, threat model, RAII pending-map fix, type-system
invariants, 30+ test inventory, and per-proxy wiring cookbook are
documented in
[Vauban_AccessGuard_Architecture_EN(1.1).md](Vauban_AccessGuard_Architecture_EN(1.1).md).
Operational triage of the `proxy-* <-> access` failure mode is in
[docs/runbooks/ipc_topology_debugging.md](../runbooks/ipc_topology_debugging.md).

### 3.6 Correlated IPC client core (`shared::correlated_ipc`)

vauban-web AsyncFd peers (access, auth, vault, audit, proxy-ssh,
proxy-rdp, proxy-iacs, proxy-mcp, proxy-db) and `shared::access_guard::RbacClient` share
`CorrelatedIpcCore`: AsyncFd `try_io` drain, a writer thread, request ids
counted from a random one (an answer to the process before is never taken
for an answer to this one), and RAII `PendingGuard` pending-map GC
(INV-CORR-1..5). Every request of `vauban-web` ends: 20 s for access, 10 s
for the vault, 25 s for auth. `SupervisorClient`
keeps its sync `poll` + SCM_RIGHTS thread and only reuses `PendingGuard`
/ `insert_pending` hygiene (0.9.31). Structural lint:
`vauban-web/scripts/check_ipc_correlated_core.sh`.

### 3.7 Kerberos KDC FD-pass (RDP)

When an RDP session needs a KDC TCP socket, the proxy asks the
supervisor via `KerberosKdcRequest`; the supervisor connects and
`send_fd`s the socket. Framed AS/TGS I/O stays in `vauban-proxy-rdp`
(root never sees Kerberos payloads). See RDP Architecture §11.3.1.

---

## 4. IPC Protocol

### 4.1 Message Format

Messages are serialized using **bincode** for efficiency:

```
┌─────────────────┬────────────────┬──────────────────────────────┬────────────────┐
│ Length (4 bytes)│ Mark (8 bytes) │ Serialized Message (bincode) │ Mark (8 bytes) │
│ Little-endian   │ Of the pipe    │ Variable length, max 256 KB  │ Again          │
└─────────────────┴────────────────┴──────────────────────────────┴────────────────┘
```

**The mark.** A pipe of the topology outlives the process at one of its
ends. The next process may find the end of a message whose beginning was
read by the one before, or write after one cut short. That end can hold
text a user chose, and nothing else would tell where the next message
begins. The supervisor draws a mark for each pipe and gives it to both
ends (`VAUBAN_IPC_PIPE_<read fd>`, with the name of the peer). A frame
without the mark is never read as a message, and nobody looks for the
next one.

**A pipe that cannot be read any more** is lost: a frame without its
mark, an impossible length, or a message that began and did not end
within 5 s. The reader exits with the code 110 + the number of the peer.
The supervisor gives that pair a new pipe and restarts both ends, each
with its linked group (§7.5).

**Sending.** A service that reads no more does not stop the one that
writes to it. In `vauban-web` and in every `AccessGuard` a thread of its
own writes each pipe, and at most 8 MiB wait behind it. The services with
one loop (`access`, `vault`, `auth`) wait 2 s for room, the supervisor
250 ms. Past that the message is refused; if a part of it was written,
the pipe is given up.

### 4.2 Message Types

```rust
pub enum Message {
    // Control messages (Supervisor <-> Services)
    Control(ControlMessage),

    // Authentication (Web -> Auth)
    AuthRequest { request_id, username, credential, source_ip },
    AuthResponse { request_id, result: AuthResult },
    MfaVerify { request_id, challenge_id, code },
    MfaVerifyResponse { request_id, success, session_id },

    // Password hashing (Web -> Auth)
    AuthVerifyPassword { request_id, password_hash, password: SensitiveString },
    AuthVerifyPasswordResponse { request_id, valid },
    AuthHashPassword { request_id, password: SensitiveString },
    AuthHashPasswordResponse { request_id, hash, error },

    // RBAC (Web/Auth/Proxy -> Access)
    RbacCheck { request_id, subject, object, action },
    RbacResponse { request_id, result: RbacResult },

    // Vault (Auth/Proxy -> Vault)
    VaultGetSecret { request_id, path },
    VaultSecretResponse { request_id, data },
    VaultGetCredential { request_id, asset_id, credential_type },
    VaultCredentialResponse { request_id, credential },

    // Vault Crypto (Any Service -> Vault)
    VaultEncrypt { request_id, domain, plaintext: SensitiveString },
    VaultEncryptResponse { request_id, ciphertext, error },
    VaultDecrypt { request_id, domain, ciphertext },
    VaultDecryptResponse { request_id, plaintext: Option<SensitiveString>, error },

    // Vault MFA (Web -> Vault)
    VaultMfaGenerate { request_id, username, issuer },
    VaultMfaGenerateResponse { request_id, encrypted_secret, plaintext_secret: Option<SensitiveString>, error },
    VaultMfaVerify { request_id, encrypted_secret, code },
    VaultMfaVerifyResponse { request_id, valid, error },
    VaultMfaGetSecret { request_id, encrypted_secret },
    VaultMfaGetSecretResponse { request_id, plaintext_secret: Option<SensitiveString>, error },

    // Audit (Web/Proxy -> Audit) -- meta / IACS media only on this pipe.
    // SSH/RDP cast/fMP4 bytes are written by the proxy on a supervisor-
    // brokered FD (`shared::recording_fd`); they do NOT ride this pipe.
    AuditEvent { timestamp, event_type, user_id, session_id, source_ip, details },
    AuditAck { timestamp },

    // SSH Session (Web <-> ProxySsh)
    SshSessionOpen { request_id, session_id, user_id, asset_id, asset_host, ... },
    SshSessionOpened { request_id, session_id, success, error },
    SshData { session_id, data },
    SshSessionClose { session_id },
    SshResize { session_id, cols, rows },

    // SSH Host Key (Web <-> ProxySsh)
    SshFetchHostKey { request_id, asset_host, asset_port },
    SshHostKeyResult { request_id, success, host_key, key_fingerprint, error },

    // RDP Session (Web <-> ProxyRdp)
    RdpSessionOpen { request_id, session_id, user_id, asset_id, asset_host, ... },
    RdpSessionOpened { request_id, session_id, success, desktop_width, desktop_height, error },
    RdpDisplayUpdate { session_id, x, y, width, height, png_data },
    RdpVideoFrame { session_id, timestamp_us, is_keyframe, width, height, data },
    RdpInput { session_id, input: RdpInputEvent },
    RdpResize { session_id, width, height },
    RdpDesktopResize { session_id, width, height },
    RdpSetVideoMode { session_id, enabled },
    RdpSessionClose { session_id },

    // RDP / SSH recording meta (Proxy* -> Audit). Media on FD, not here.
    RdpRecordingStart { session_id, width, height, ... },
    RdpRecordingEnd { session_id, ... },  // enriched integrity / lossy fields
    SshRecordingStart { session_id, width, height, asset_name, username, ... },
    SshRecordingEnd { session_id, ... },

    // Kerberos KDC FD-pass (ProxyRdp -> Supervisor): empty-data wire + send_fd
    KerberosKdcRequest { request_id, session_id, kdc_host, kdc_port },
    KerberosKdcResponse { request_id, session_id, success, error },

    // Recording File Brokering (Service -> Supervisor)
    RecordingFileRequest { request_id, session_id, relative_path, read_only },
    RecordingFileResponse { request_id, session_id, success, error },

    // ACME Certificate Management (Web <-> Supervisor)
    AcmeRenewRequest { request_id, directory_url, domains, email, ... },
    AcmeRenewResponse { request_id, success, error, cert_pem, key_pem: Option<SensitiveString> },
    AcmeChallengeInstall { request_id, domain, challenge_cert_der, challenge_key_der },
    AcmeChallengeRemove { request_id, domain },
    AcmeCertActivate { request_id, cert_pem, key_pem: SensitiveString },

    // TLS Certificate Provisioning (Supervisor -> Web)
    TlsCertProvision { cert_pem, key_pem: SensitiveString },

    // TCP Connection Brokering (Web -> Supervisor -> Proxy)
    TcpConnectRequest { request_id, session_id, host, port, target_service },
    TcpConnectResponse { request_id, session_id, success, error },

    // Access Control (Web <-> Access)
    AccessRequest { request_id, request: AccessRequest },
    AccessResponse { request_id, response: AccessResponse },

    // Admin Commands (Supervisor -> Services)
    AdminCommand { request_id, command: AdminCommand },
    AdminResponse { request_id, response: AdminResponse },
}
```

### 4.3 Control Messages

```rust
pub enum ControlMessage {
    Drain,                              // Stop accepting new requests
    DrainComplete { pending_requests }, // Service is idle
    Ping { seq },                       // Heartbeat request
    Pong { seq, stats },                // Heartbeat response
    Shutdown,                           // Immediate shutdown
}
```

While the supervisor waits for that Pong it may already have a broker
request queued on the same pipe (`TcpConnectRequest`,
`RecordingFileRequest`, and the other child-to-supervisor messages).
That message is not a Pong, so it is set aside and dispatched on the
next pass of the service loop. It is not discarded.

The supervisor performs file operations as root for services that have
dropped privileges. Each request passes two independent checks: the path
is validated and confined, and the caller must be a service that has a
reason to ask. The second check is a single table in
`vauban-supervisor/src/file_broker.rs`, default deny:

| Operation | Message | Allowed callers |
|-----------|---------|-----------------|
| Write a recording file | `RecordingFileRequest { read_only: false }` | `proxy_ssh`, `proxy_rdp`, `proxy_mcp`, `proxy_db`, `audit` |
| Read a recording back | `RecordingFileRequest { read_only: true }` | `web` |
| Open an audit-log segment | `AuditLogFileRequest` | `audit` |
| Unlink a raw capture | `RecordingFileUnlinkRequest` | `audit` |
| Delete a recording | `RecordingDeleteRequest` | `web` |
| Compress a capture (retired) | `RecordingFileGzipRequest` | none |

A write lease passes a third check, by session and by file
(`vauban-supervisor/src/file_broker.rs`, since 0.9.53).

**Which service serves the session.** The supervisor verifies a signed
session token before it brokers the TCP connection of a session to its
proxy. The token names the session and the service it was minted for,
and no sandboxed service can forge one. `session_owner` keeps that
fact: once the token of session S has been accepted for service X, S is
served by X. An entry never changes service (a token for the same
session and another service is refused), the table is bounded, and a
lease on a session it does not know is refused. When the table is
full the least recently used session goes first: an accepted token
and a granted lease count as a use, so a long session that keeps
obtaining files is not the one forgotten. A request that is refused
is not a use: a service cannot keep its sessions in the table by
naming them. The table lives in memory:
the services, and every session with them, do not outlive the
supervisor.

**What a proxy may ask for.** The path must be
`YYYY/MM/<session_id>/<file>`, with the session identifier as a whole
directory name. A proxy obtains a lease only on a session recorded
under its own name, and only on a file of its own format:

| Caller | Files |
|--------|-------|
| `proxy_ssh` | `session.cast` |
| `proxy_rdp` | `NNN.mp4` |
| `proxy_mcp` | `session.mcp.jsonl`, `session.cast`, `meta.json` |
| `proxy_db` | `session.mysql.jsonl`, `session.postgres.jsonl`: created new, never an existing file, for the session it serves |

**One folder per session.** The first lease of a session fixes its
folder (`YYYY/MM/<session>`). A lease in another one is refused, for the
proxy and for audit.

**What audit may ask for.** The audit service writes the seal
(`meta.json`) of an SSH or RDP session and the whole IACS bundle. It
asks with `AuditRecordingFileRequest`, which names `source`: the proxy
whose pipe carried the message that made audit ask. The pipe is the
identity; each audit handler sets the value, none reads it from a
message. The plain `RecordingFileRequest` no longer grants anything to
audit.

| Source | Files | Condition |
|--------|-------|-----------|
| `proxy_ssh`, `proxy_rdp` | `meta.json` | that proxy serves the session |
| `proxy_iacs` | `session.json`, `meta.json`, `channels/NNN.pcap`, `channels/NNN.pcap.gz` | `proxy_iacs` serves the session |
| `proxy_db` | `meta.json` | `proxy_db` serves the session |

An IACS session records from the moment the operator authenticates
(`session.json`), before its first channel asks for a connection, and
a session without a channel never asks for one. `vauban-web` therefore
presents the session token when it opens the tunnel
(`SessionClaimRequest`): the supervisor verifies it exactly as for a
connection, records the session for `proxy_iacs`, and opens no socket.
Only `web` may claim, and only for `ProxyIacs`; a proxy that could
claim would claim the session of another. If the claim is refused the
tunnel is not opened.

The table is in memory, so the identifier of a closed SSH, RDP or MCP
session can be recorded again after a restart or an eviction. The
session directory is the second guard: an IACS file is refused where
`session.cast`, `session.mcp.jsonl` or `001.mp4` already is.

**How the file is opened.** `shared::recording_open` descends from the
storage base one component at a time with
`openat(O_DIRECTORY | O_NOFOLLOW)` and opens the file `O_NOFOLLOW`: a
symlink planted in `YYYY`, `MM` or the session directory stops the
request instead of taking root outside the storage tree. Every file is
created with `O_EXCL`, except IACS `session.json`, which audit writes
at session start and again at session end and is the only file ever
truncated. A lease on a file that holds data fails with
`recording_file_exists`. A file that exists and is still empty is
reopened: a lease whose reply was lost can be asked again, by the
service that serves the session and by no other. Any other path is
answered with `recording_path_not_allowed` and creates nothing.

The unlink broker follows the same rules: it removes
`YYYY/MM/<session_id>/channels/NNN.pcap` of an IACS session, without
following a symlink, and nothing else. The audit service refuses a
recording-end message whose metadata path is not a `meta.json`.

What remains open:

- The read and delete brokers (web only) keep canonical containment
  rather than the no-follow walk: a deployment may link old months to
  another volume.
- The table holds 262 144 sessions. A session that stayed idle while
  that many others were used is forgotten and can no longer obtain a
  new file.

A TCP connection has its own callers as well, checked before anything
else. A target that needs no session token has one: only `mailer` may
ask for the SMTP relay and only `auth` for the directory, before the
host whitelist is consulted. A target gated by a session token is
asked for by `web`, which opens the session, or by the proxy that
serves it: `web` and `proxy_ssh` for `ProxySsh`, `web` for `ProxyRdp`,
`proxy_iacs` for `ProxyIacs`, `web` and `proxy_mcp` for `ProxyMcp`,
`proxy_db` alone for `ProxyDb` (`vauban-web` never asks for a SQL
destination; the token of a route test it relays to `proxy_db`). A
valid token presented by another service is refused before it is read
(`TCP_CONNECT_CALLERS`, since 0.9.65). A new proxy is one row.

A request from any other service is answered with the fixed text
`caller_not_allowed` and touches no file. The caller is the service key
the supervisor assigned to the pipe the message arrived on, not a field
of the message. ACME renewal follows the same rule; see the ACME TLS
architecture document, section 7.1.

After `sendmsg` has placed a brokered descriptor in the child's socket
buffer, the supervisor keeps its own copy for 5 seconds
(`BROKERED_FD_LINGER`) and then closes it. Those 5 seconds are not an
acknowledgement from the child. `sendmsg` has already delivered the
descriptor into the receiver's buffer; the linger only stops the
supervisor from closing its copy before the child has called `recvmsg`.

### 4.4 File Descriptor Passing

For connection handoff (e.g., passing a client socket to a proxy), we use **SCM_RIGHTS**:

```rust
// Send a file descriptor with the number of the request it answers
pub fn send_fd(socket_fd: RawFd, fd_to_send: RawFd, request_id: u64) -> Result<()>;

// The next one, when it answers `request_id`; it stays there otherwise
pub fn next_fd_of(socket_fd: RawFd, request_id: u64) -> Result<OwnedFd>;

// For a service with one request at a time: any other is closed
pub fn only_fd_of(socket_fd: RawFd, request_id: u64, until: Instant) -> Result<OwnedFd>;
```

A descriptor has no name of its own. The number tells the one of a session
from the one of another session whose receipt failed, or that nobody waited
for any more: a session never gets the connection, or the recording file, of
another.

### 4.5 One log event, one line

Every service logs text that another process or the network supplied:
an error string from a proxy, a path from a request, a server banner.
With the plain text formatter a line feed in such a value starts a new
line, and whoever chose the value writes the rest of it: a forged
entry that reads like the service's own.

Since 0.9.53 every service builds its log subscriber with
`shared::log_line::SingleLine` (`SingleLineStderr` for the stdio MCP
bridge, whose standard output is a protocol). The formatter writes
each event with a single `write_all`; the writer under it escapes every
carriage return and line feed of the event except the terminator. One
place covers every call site of every service, whatever sigil (`%`,
`?`) or format string the call uses. The JSON formatter already escapes
them.

`shared/scripts/check_log_single_line.sh` fails when a subscriber is
built without it, or with a writer that replaces it. Text that does not
go through `tracing` (a panic message, the standard error of a child
before its subscriber exists) is not covered.

---

## 5. Process Sandboxing

### 5.1 Overview

Every de-privileged service enters an OS sandbox through
[`shared::sandbox::enter_sandbox`](../../shared/src/sandbox/mod.rs).
Callers build a [`SandboxProfile`](../../shared/src/sandbox/mod.rs)
of intent-level resources (IPC pipe, SCM_RIGHTS socket, connected
socket, listener, writable directory, read-only path) and commit it
once. The backend is selected at compile time. FreeBSD is the
production target; the rest of §5.2–§5.6 describes that Capsicum
backend. The other backends are §5.4.

**Capsicum** is FreeBSD's capability-based security framework. After
`cap_enter`, a process can only access pre-opened file descriptors,
further narrowed with `cap_rights_limit` unless the profile opts out
(vauban-web does, because tokio/axum need a right set that is not
worth enumerating; `cap_enter` remains the wall).

### 5.2 Sandbox Entry Sequence

Each service follows this pattern:

```rust
fn run_service() -> Result<()> {
    // 1. Get IPC file descriptors from environment
    let ipc_read_fd = env::var("VAUBAN_IPC_READ")?.parse()?;
    let ipc_write_fd = env::var("VAUBAN_IPC_WRITE")?.parse()?;
    
    // 2. Clear environment variables immediately
    env::remove_var("VAUBAN_IPC_READ");
    env::remove_var("VAUBAN_IPC_WRITE");
    
    // 3. Open ALL required resources BEFORE cap_enter()
    let db_conn = connect_to_database()?;
    
    // 4. Limit FD rights
    cap_rights_limit(ipc_read_fd, CAP_READ | CAP_EVENT)?;
    cap_rights_limit(ipc_write_fd, CAP_WRITE)?;
    cap_rights_limit(db_fd, CAP_READ | CAP_WRITE | CAP_CONNECT)?;
    
    // 5. ENTER CAPABILITY MODE (point of no return)
    cap_enter()?;
    
    // 6. Main loop - no new resources can be opened
    main_loop()
}
```

### 5.3 Capability Rights

| Resource | Rights |
|----------|--------|
| IPC read pipe (`CapRights::read_write`) | `CAP_READ`, `CAP_WRITE`, `CAP_FSTAT`, `CAP_EVENT` |
| IPC write pipe (`CapRights::read_write`) | `CAP_READ`, `CAP_WRITE`, `CAP_FSTAT`, `CAP_EVENT` |
| Database socket (`CapRights::tcp_connection`) | `CAP_READ`, `CAP_WRITE`, `CAP_EVENT`, `CAP_FSTAT`, `CAP_GETSOCKOPT`, `CAP_SETSOCKOPT`, `CAP_GETPEERNAME`, `CAP_GETSOCKNAME` |
| FD-receiver socket (`CapRights::fd_receiver_socket`) | `CAP_READ`, `CAP_EVENT`, `CAP_FSTAT`, `CAP_GETSOCKOPT` |
| Listening socket (`CapRights::listening_socket`) | `CAP_ACCEPT`, `CAP_LISTEN`, `CAP_EVENT`, `CAP_FCNTL`, `CAP_FSTAT`, `CAP_GETSOCKNAME`, `CAP_GETSOCKOPT`, `CAP_SETSOCKOPT`, **plus** `CAP_READ`, `CAP_WRITE`, `CAP_GETPEERNAME` (inherited by every accepted child fd, see §5.6.3c) |

> **CRITICAL (FreeBSD)**: `accept(2)` inherits the listening socket's
> cap-rights into every newly-accepted fd via `cap_rights_inherit()`.
> Therefore EVERY right that the eventual connected socket needs
> (read, write, getpeername, ...) MUST be set on the listening
> socket -- otherwise the very first `read()` / `write()` on the
> accepted fd fails with errno 93 ("Capabilities insufficient") and
> the application protocol stalls *before* the first byte is sent.
> These cap-rights exist only on FreeBSD. macOS runs the no-op backend
> (§5.4) and Linux confines with Landlock + seccomp, which has no
> `cap_rights_inherit`. Neither reproduces errno 93, so this class of
> bug shows up on FreeBSD only (production repro on FreeBSD 14, May
> 2026, see runbook `iacs_ews_onboarding.md` v0.7.16). Pinned by
> `shared::sandbox::capsicum::tests::test_cap_rights_listening_socket`.

### 5.4 Sandbox backends

`enter_sandbox` dispatches on `target_os`. `SandboxRequirement::Required`
fails closed when the mechanism is missing. `BestEffort` (the default)
is the development downgrade.

| OS | Module | What `enter_sandbox` commits | If the mechanism is missing |
|----|--------|------------------------------|-----------------------------|
| FreeBSD | `sandbox::capsicum` | `cap_rights_limit` on declared fds, then `cap_enter` | Production target |
| Linux | `sandbox::linux` | `PR_SET_NO_NEW_PRIVS`, then Landlock (deny-all filesystem, then the declared paths), then a seccomp-bpf allowlist installed with `TSYNC` | `PR_SET_NO_NEW_PRIVS` and seccomp always fail closed. A Landlock gap fails closed under `Required` and warns under `BestEffort` |
| OpenBSD | `sandbox::openbsd` | `unveil` the declared paths, lock the unveil list, then `pledge` | Same `Required` / `BestEffort` split |
| Other (macOS) | `sandbox::noop` | No confinement | `BestEffort` logs `Running without sandbox` and continues. `Required` refuses to boot |

Linux and OpenBSD are best-effort confinements for operators who are
not on the FreeBSD appliance. They are not a second supported
production target. The Linux seccomp base list is an approximation of
the tokio / std syscalls and has to be validated on real x86_64 and
aarch64 hardware: a missing syscall returns `EPERM` at runtime.

The Linux base allowlist does not include `socket`, `connect`, or
`bind`. Once the sandbox is entered, a leaf cannot open a new TCP
connection; it uses fds it already holds or fds the supervisor passes
with `SCM_RIGHTS`, the same constraint Capsicum imposes. Seccomp is
the syscall wall cited for `vauban-access` in §5.5.4. Landlock is the
path wall for `WritableDir` and `ReadablePath`.

`enter_capability_mode` lives in the FreeBSD backend and only calls
`capsicum::enter()`. There is no non-FreeBSD branch that logs
`Capsicum not available: running without sandbox` and returns success.
That warning belonged to the pre-`shared::sandbox` code, which treated
Linux as unconfined.

### 5.5 vauban-web Sandboxing

`vauban-web` is an async web server using Tokio and Axum. It requires special handling for Capsicum sandboxing due to its use of connection pools and multiplexed connections.

#### 5.5.1 Pre-sandbox Resource Acquisition

Before entering capability mode, vauban-web must:

1. **Bind the HTTPS listening socket** - Network namespace access required
2. **Load TLS certificates** - File system access required
3. **Pre-establish all database connections** - Fixed-size pool
4. **Initialize rate limiter** - In-memory, single-process (opens no socket)

```rust
// Simplified startup sequence
async fn main() -> Result<()> {
    // 1. Bind socket BEFORE sandbox
    let listener = TcpListener::bind(addr).await?;
    
    // 2. Load TLS configuration (opens certificate files)
    let tls_config = load_tls_config(&config).await?;
    
    // 3. Create fixed-size database pool (all connections pre-established)
    let db_pool = create_pool_sandboxed(&config)?;
    
    // 4. Create the in-memory rate limiter (no network, sandbox-safe)
    let rate_limiter = RateLimiter::in_memory();
    
    // 5. Enter sandbox
    enter_sandbox(&listener)?;
    
    // 6. Serve requests (no new FDs can be opened)
    serve(listener, tls_config, app).await
}
```

#### 5.5.2 Fixed-Size Database Pool

Unlike the standard dynamic pool, the sandboxed pool:

- Sets `max_size = min_idle` to pre-establish all connections
- Uses `test_on_check_out(true)` to detect dead connections
- Validates all connections at startup before `cap_enter()`

```rust
pub fn create_pool_sandboxed(config: &Config) -> AppResult<DbPool> {
    let pool_size = config.database.max_connections;
    
    Pool::builder()
        .max_size(pool_size)
        .min_idle(Some(pool_size))  // Pre-establish ALL connections
        .test_on_check_out(true)
        .build(manager)?
}
```

#### 5.5.3 Connection Loss Handling

If a database connection is lost after `cap_enter()`:

1. The health check endpoint (`/health`) returns 503 Service Unavailable
2. The service continues to operate with degraded functionality
3. If connection cannot be recovered, exit with code 100 for respawn

```rust
pub fn get_connection_or_exit(pool: &DbPool) -> DbConnection {
    match pool.get() {
        Ok(conn) => conn,
        Err(e) => {
            tracing::error!("DB connection lost in sandbox mode: {}", e);
            std::process::exit(100);  // Trigger supervisor respawn
        }
    }
}
```

#### 5.5.4 Sandboxed Services Summary

| Service | Sandboxed | Notes |
|---------|-----------|-------|
| `vauban-supervisor` | No | Needs to spawn/manage children |
| `vauban-web` | **Yes** | Fixed pool, in-memory rate limiter (no external cache; opens no socket), pre-bound listener + supervisor SCM_RIGHTS socket declared as a dedicated fd receiver (`WEB_KINDS = [Listener, FdReceiver]`; drives the OpenBSD `recvfd` promise) |
| `vauban-auth` | Yes | IPC + SCM_RIGHTS fd receiver (LDAPS broker) |
| `vauban-access` | Yes | IPC only (`ACCESS_KINDS = [IpcPipe]`); the PostgreSQL sockets are pre-opened by the service itself before the sandbox and intentionally not rights-limited per fd -- the wall is `cap_enter`/seccomp, no reconnection is possible |
| `vauban-vault` | Yes | IPC only (no DB, no network) |
| `vauban-audit` | Yes | IPC + SCM_RIGHTS socket declared as a dedicated fd receiver (`AUDIT_KINDS = [IpcPipe, FdReceiver]`; WORM segment / recording fds delegated by the supervisor) |
| `vauban-proxy-ssh` | Yes | IPC + pre-established connections via FD passing |
| `vauban-proxy-rdp` | Yes | IPC + pre-established connections via FD passing |
| `vauban-proxy-iacs` | Yes | IPC + pre-bound listening FD with `O_NONBLOCK` (`VAUBAN_IACS_LISTENER_FD`) + pre-loaded russh Ed25519 host key FD (`VAUBAN_IACS_HOST_KEY_FD`, rewound with `lseek(0)` before each `execv`) + per-asset upstream connections via SCM_RIGHTS broker. Boot ordering is Capsicum-aware (see §5.6.3c). |
| `vauban-proxy-mcp` | Yes | IPC + pre-bound Streamable HTTP listener + SCM_RIGHTS fd receiver (upstream sockets and recording files brokered by the supervisor); see the MCP architecture document |
| `vauban-proxy-db` | Yes | IPC + pre-bound SSH listening FD (`VAUBAN_DB_LISTENER_FD`) + read-only host key FD (`VAUBAN_DB_HOST_KEY_FD`) + optional read-only CA bundle FD (`VAUBAN_DB_CA_BUNDLE_FD`), all read before the sandbox + SCM_RIGHTS fd receiver: one brokered socket and one leased journal file per SQL connection (§5.8) |
| `vauban-mailer` | Yes | Supervisor control channel + SCM_RIGHTS fd receiver for the SMTP socket (relay whitelist); no peer pipe |

### 5.6 TCP Connection Brokering for Sandboxed Proxies

#### 5.6.1 The Problem

After entering Capsicum capability mode, sandboxed processes cannot:

1. **Perform DNS resolution** - Requires access to `/etc/resolv.conf` and DNS servers
2. **Open new TCP connections** - Requires the `connect()` system call on new sockets

This creates a challenge for proxy services (`vauban-proxy-ssh`, `vauban-proxy-rdp`, `vauban-proxy-iacs`, `vauban-proxy-mcp`, `vauban-proxy-db`) that need to connect to target hosts on demand.

#### 5.6.2 The Solution: Supervisor-Brokered Connections

The supervisor acts as a **connection broker** for sandboxed proxies:

1. The supervisor remains outside the sandbox (never calls `cap_enter()`)
2. Proxies request TCP connections via IPC messages
3. The supervisor performs DNS resolution and TCP connect, in a thread beside its loop
4. The connected socket is passed to the proxy via **SCM_RIGHTS** over a Unix socket pair

This approach maintains the OpenSSH-style privilege separation model: sandboxed processes handle protocol logic while privileged operations (network access) remain in the supervisor.

> **Cryptographic gating of the broker.** Every `TcpConnectRequest` carries a short-lived session token signed by `vauban-access` (Ed25519 and ML-DSA-65). Before any DNS resolution or `connect(2)`, the supervisor checks that the caller may ask for this target, then verifies the token against the `(host, port, target_service, session_id)` tuple actually being requested, and rejects unverified or replayed tokens fail-closed. This prevents a compromised `vauban-web` from using the broker as an unauthenticated network probe inside the trusted side of the bastion, and a compromised proxy from obtaining a connection `vauban-access` did not decide: a proxy holds the verifying key, which signs nothing. The supervisor draws the pair at start and gives the issuer key to `vauban-access` alone (`VAUBAN_SESSION_TOKEN_ISSUER_KEY`) and the verifying key to each proxy (`VAUBAN_SESSION_TOKEN_VERIFYING_KEY`). Token format, flow, keys and the detailed threat-model argumentation live in [Vauban_AccessGuard_Architecture_EN(1.1).md §6](Vauban_AccessGuard_Architecture_EN(1.1).md#6-cryptographic-session-token-gate).

**Beside the loop** (`connects.rs`). The loop also answers the heartbeats and
the recording leases of every service. A target that is slow or silent, or a
DNS server that is, holds a thread and never the loop. Each connection has 10 s
in all for its name and its addresses (5 s for MCP). At most 64 are under way
for each service that gets the sockets, 16 of them to one server, and 32 names
are resolved for it: the targets of one protocol never take the places of the
directory or of the mail relay. The place is taken before the token is spent.
The leases of KDC sockets follow the same path.

**Refused targets** (`target.rs`). For SSH, SFTP, RDP, SQL, IACS and MCP, each
resolved address is judged right before the connect:

| Address | Opened by |
|---|---|
| The bastion: loopback and the addresses of its interfaces | `[targets].allow_loopback_targets` for SSH and RDP; `allow_loopback_targets` of `[ssh.database]`, `[industrial.iacs_tunnel]` and `[mcp]` |
| A port the bastion listens on, on one of these addresses | Never |
| Link-local | `[targets].allow_link_local_targets`, MCP excepted |
| The metadata services of a cloud | Never |
| Unspecified, multicast, broadcast | Never |

The mail relay, the directory and the KDCs are hosts of the supervisor's own
configuration: their whitelist judges them.

#### 5.6.3 Architecture Diagram (SSH)

```mermaid
flowchart TB
    subgraph supervisor [vauban-supervisor - NOT sandboxed]
        S["Process Manager<br/>DNS Resolution<br/>TCP Connection Broker"]
    end

    subgraph web [vauban-web - Sandboxed]
        W["HTTPS Server<br/>WebSocket Handler"]
    end

    subgraph proxy [vauban-proxy-ssh - Sandboxed]
        P["SSH Protocol<br/>Session Management"]
    end

    subgraph target [Target Host]
        T["SSH Server"]
    end

    W -->|"1. TcpConnectRequest"| S
    S -->|"2. DNS + TCP connect"| T
    S -->|"3. Send FD via SCM_RIGHTS"| P
    S -->|"4. TcpConnectResponse"| W
    W -->|"5. SshSessionOpen"| P
    P <-->|"6. SSH Protocol"| T
```

#### 5.6.3b Architecture Diagram (RDP)

The same brokering pattern applies to RDP sessions. The only differences are the `target_service` field (`ProxyRdp`) and the session open message (`RdpSessionOpen`).

```mermaid
flowchart TB
    subgraph supervisor [vauban-supervisor - NOT sandboxed]
        S["Process Manager<br/>DNS Resolution<br/>TCP Connection Broker"]
    end

    subgraph web [vauban-web - Sandboxed]
        W["HTTPS Server<br/>WebSocket Handler"]
    end

    subgraph proxy [vauban-proxy-rdp - Sandboxed]
        P["RDP Protocol<br/>H.264 Encoding"]
    end

    subgraph target [Target Host]
        T["RDP Server"]
    end

    W -->|"1. TcpConnectRequest"| S
    S -->|"2. DNS + TCP connect"| T
    S -->|"3. Send FD via SCM_RIGHTS"| P
    S -->|"4. TcpConnectResponse"| W
    W -->|"5. RdpSessionOpen"| P
    P <-->|"6. RDP Protocol"| T
```

#### 5.6.3c Architecture Diagram (IACS / EWS tunnel)

`vauban-proxy-iacs` is the third sandboxed proxy. Compared to SSH and RDP it has THREE additional FD-passing seams plus a strict Capsicum-aware boot ordering:

1. **Pre-bound listening FD (`VAUBAN_IACS_LISTENER_FD`).** The proxy is EWS-facing and accepts inbound `russh` sshd connections; under Capsicum it cannot call `bind(2)`. The supervisor binds `industrial.iacs_tunnel.bind_addr` BEFORE the proxy is forked, **sets `O_NONBLOCK` on the listener while still pre-Capsicum** (the flag lives on the kernel file table entry and is inherited across `fork+execv`; calling `set_nonblocking` later from the proxy would issue `ioctl(FIONBIO)` post-`cap_enter` and fail with errno 93 because the inherited fd lacks `CAP_IOCTL`), and exports the listener FD via the `VAUBAN_IACS_LISTENER_FD` environment variable. The proxy's `main.rs` reads that FD, calls `setup_service_sandbox_with_listeners` which grants the listener `CapRights::listening_socket()` -- including the `CAP_READ` / `CAP_WRITE` / `CAP_GETPEERNAME` rights propagated by `accept()` to every connected child fd (§5.3) -- and then enters Capsicum.
2. **Pre-loaded sshd host key FD (`VAUBAN_IACS_HOST_KEY_FD`).** The russh server requires an OpenSSH-encoded Ed25519 host key; under Capsicum the proxy cannot `open(2)` an absolute path (errno 94). The supervisor calls `shared::iacs_host_key::prepare_host_key_fd(host_key_path)` at boot (load-or-generate with mode 0600, then `OpenOptions::new().read(true).open(path)`) and exports the resulting read-only FD via `VAUBAN_IACS_HOST_KEY_FD`. The proxy consumes it (single-shot `read_to_string` + `PrivateKey::from_openssh`) BEFORE entering Capsicum, then drops the FD. The supervisor calls `lseek(fd, 0, SEEK_SET)` BEFORE every `execv` of `proxy_iacs` (boot, `respawn_service`, and `kill_and_respawn`) because the kernel keeps the file position cursor on the file table entry shared between supervisor and forked children -- without this rewind, every respawn after the first crash-loops on `PEM preamble contains invalid data (NUL byte)` (the second proxy reads from EOF). The PEM blob is `zeroize()`d on both supervisor and proxy sides as soon as `PrivateKey` is parsed.
3. **Per-asset upstream connections.** Once an EWS opens a `direct-tcpip` channel to its asset's pinned `(asset.hostname, asset.port)`, the proxy's `SupervisorBrokerOpener` emits a `TcpConnectRequest` tagged with `target_service = ProxyIacs` and the signed token of the session. The supervisor judges each resolved address as for every other protocol (§5.6.2): the bastion, its listeners and the metadata services are refused. A session opens several channels at once: the proxy takes each socket by the number of its request.

##### Boot ordering (Capsicum-aware)

The proxy's `main.rs` strictly orders pre- and post-`cap_enter` work:

1. Read FDs and env knobs.
2. Load the session-token verifying key.
3. Wire `AccessGuard::from_env` (defense-in-depth RBAC re-check).
4. Open the audit IPC channel.
5. **Drain the host key FD via `read_host_key_from_fd`** (single-shot read; FD closed before sandbox).
6. **Construct both `AsyncIpcChannel` instances** (`supervisor_channel`, `web_channel`). `AsyncIpcChannel::new` calls `set_nonblocking(read_fd)` -- a `fcntl(F_GETFL/F_SETFL)`. The IPC pipe FDs receive `CapRights::read_write()` from the sandbox, and that cap-set deliberately omits `CAP_FCNTL`; the wrapping MUST therefore happen pre-`cap_enter`. The non-blocking flag lives on the file table entry and survives the sandbox transition. (Mirrors the long-standing `vauban-proxy-ssh::main` ordering. Pinned by `iacs_async_ipc_channels_constructed_before_capsicum`.)
7. Call `setup_service_sandbox_with_listeners(ipc_fds, None, fd_receiver_fds, listener_fds)` and enter Capsicum.
8. Spawn the russh accept loop on the inherited listener FD (no `set_nonblocking` here -- the supervisor already set it).
9. Spawn the `AccessGuard` dispatcher.
10. Spawn the supervisor / web pipe writer tasks (consume the `mpsc::UnboundedReceiver`s drained by the russh handlers).
11. Enter the main IPC event loop.

Each step is pinned by source-grep tests in `vauban-proxy-iacs/tests/host_key_loaded_before_capsicum_test.rs` and `vauban-supervisor/tests/iacs_listener_pre_bind_test.rs`.

```mermaid
flowchart TB
    subgraph supervisor [vauban-supervisor - NOT sandboxed]
        S["Process Manager<br/>DNS Resolution<br/>TCP Connection Broker<br/>Anti-SSRF guards (self-listener, loopback)"]
    end

    subgraph web [vauban-web - Sandboxed]
        W["HTTPS Server<br/>IACS Handler"]
    end

    subgraph proxy [vauban-proxy-iacs - Sandboxed]
        P["russh sshd<br/>(EWS-facing)<br/>Per-session pinned (asset.host, asset.port)"]
    end

    subgraph ews [Engineering Workstation]
        E["SSH client (operator key)"]
    end

    subgraph target [IACS asset]
        T["Modbus / OPC-UA / DNP3 / IEC-104 endpoint"]
    end

    S -.->|"0a. pre-bind listener FD (O_NONBLOCK)<br/>(VAUBAN_IACS_LISTENER_FD)"| P
    S -.->|"0b. pre-load host key FD (lseek 0 each spawn)<br/>(VAUBAN_IACS_HOST_KEY_FD)"| P
    W -->|"1. mint session token (asset.host, asset.port, ProxyIacs)"| supervisor
    W -->|"2. IacsTunnelOpen (token + per-asset target)"| P
    E -->|"3. SSH handshake on inherited listener"| P
    P -->|"4. TcpConnectRequest (ProxyIacs, asset.host:asset.port)"| S
    S -->|"5. anti-SSRF guards + DNS + connect"| T
    S -->|"6. send upstream FD via SCM_RIGHTS"| P
    P <-->|"7. relay (per-session validate_target)"| T
    P -.->|"8. IacsTunnelStatusUpdate / Closed"| W
```

The per-asset target is pinned ONCE at session creation time inside `vauban-web`'s IACS handler (using `asset.hostname:asset.port`) and travels end-to-end as the session token's `(host, port)` binding plus the `IacsTunnelOpenRequest` `asset_host` / `asset_port` fields. The proxy enforces the same target on every `direct-tcpip` open via `relay::validate_target`. Cross-asset swap (e.g. EWS asks for `10.0.0.2:502` while the session was minted for `10.0.0.1:502`) is rejected at the proxy layer; cross-protocol replay (a token minted for `ssh` accepted on `iacs_tunnel`) is rejected at the cryptographic gate.

#### 5.6.4 File Descriptor Passing with SCM_RIGHTS

Unix sockets support passing file descriptors between processes using the `SCM_RIGHTS` control message type. This mechanism allows the supervisor to:

1. Create a TCP connection to the target host
2. Send the connected socket's file descriptor to the proxy
3. The proxy receives a fully functional TCP connection without ever calling `connect()`

The flow is identical for both SSH and RDP proxies. The only difference is the `target_service` field in the request and the session open message that follows (`SshSessionOpen` vs `RdpSessionOpen`).

```mermaid
sequenceDiagram
    participant W as vauban-web
    participant S as vauban-supervisor
    participant P as Proxy (SSH or RDP)
    participant T as Target Host

    Note over S,P: At startup, supervisor creates<br/>Unix socketpair for FD passing

    W->>S: TcpConnectRequest(session_id, host, port, target_service)
    S->>S: DNS resolution: host -> IP
    S->>T: TCP connect(IP:port)
    T->>S: Connection established
    
    Note over S,P: SCM_RIGHTS over Unix socketpair
    S->>P: send_fd(connected_socket)
    P->>P: recv_fd() -> OwnedFd
    P->>P: Store FD in pending_connections[session_id]
    
    S->>W: TcpConnectResponse(success=true)
    W->>P: SshSessionOpen or RdpSessionOpen(session_id, ...)
    
    Note over P: Retrieve pre-connected FD
    P->>P: pending_connections.remove(session_id)
    P->>T: Protocol handshake over pre-connected socket
```

#### 5.6.5 Unix Socketpair for FD Passing

Standard Unix pipes do not support `SCM_RIGHTS`. A dedicated Unix socket pair is created for file descriptor passing:

```rust
// Create socketpair at service spawn time
let (supervisor_socket, proxy_socket) = socketpair(
    AddressFamily::Unix,
    SockType::Stream,
    None,
    SockFlag::empty()
)?;

// Pass proxy_socket to the child via environment variable
env::set_var("VAUBAN_FD_PASSING_SOCKET", proxy_socket.as_raw_fd().to_string());

// Supervisor keeps supervisor_socket for sending FDs
// One socketpair per proxy service
fd_passing_sockets.insert(Service::ProxySsh, supervisor_socket);
// fd_passing_sockets.insert(Service::ProxyRdp, supervisor_socket_rdp);
```

#### 5.6.6 Message Types

```rust
// Request supervisor to establish a TCP connection
TcpConnectRequest {
    request_id: u64,
    session_id: String,    // Correlates FD with subsequent SshSessionOpen
    host: String,          // Hostname (DNS resolved by supervisor)
    port: u16,
    target_service: Service,  // ProxySsh or ProxyRdp
}

// Response after connection attempt
TcpConnectResponse {
    request_id: u64,
    session_id: String,
    success: bool,
    error: Option<String>,  // DNS failure, connection refused, etc.
}
```

#### 5.6.7 Capsicum Rights for FD Receiver Socket

The Unix socket used to receive file descriptors has minimal capabilities:

| Capability | Purpose |
|------------|---------|
| `CAP_READ` | Receive data and `SCM_RIGHTS` messages |
| `CAP_EVENT` | Poll/kqueue for async I/O |
| `CAP_FSTAT` | Socket status checks |
| `CAP_GETSOCKOPT` | Socket option queries |

The socket does **not** have `CAP_WRITE`, `CAP_CONNECT`, or `CAP_ACCEPT` since it only receives.

#### 5.6.8 Direct connect before the sandbox

SSH and RDP proxies accept a supervisor-passed TCP fd when one is
present, and open the socket themselves only when it is not. The
direct path is the pre-sandbox / no-op-backend path (macOS
`BestEffort`). After `enter_sandbox` on FreeBSD, Linux, or OpenBSD,
`connect` is not available (§5.4), so a sandboxed proxy must use the
brokered fd:

```rust
// SSH proxy: fallback to direct connect
let session = if let Some(fd) = config.preconnected_fd {
    let stream = TcpStream::from_std(unsafe { 
        std::net::TcpStream::from_raw_fd(fd.into_raw_fd()) 
    })?;
    client::connect_stream(ssh_config, stream, handler).await?
} else {
    client::connect(ssh_config, addr, handler).await?
};

// RDP proxy: same pattern
let stream = if let Some(fd) = config.preconnected_fd {
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd.into_raw_fd()) };
    std_stream.set_nonblocking(true)?;
    TcpStream::from_std(std_stream)?
} else {
    // DNS resolution + TcpStream::connect (only works outside sandbox)
    TcpStream::connect(server_addr).await?
};
```

#### 5.6.9 Error Handling

| Error Condition | Handling |
|----------------|----------|
| DNS resolution failure | Return error in `TcpConnectResponse` |
| Connection refused | Return error in `TcpConnectResponse` |
| Connection timeout | Return error in `TcpConnectResponse` |
| FD passing failure | Log error, return failure in response |
| Too many connections under way | Refused at once; the token is not spent |
| Descriptor lost or late | Only its session fails: the next ones are taken by their number |
| Descriptor sent, but its message could not be | The service is stopped and restarted |

#### 5.6.10 Security Benefits

1. **Complete Network Isolation**: Sandboxed proxies have zero network capabilities
2. **Controlled DNS**: Only supervisor can resolve hostnames (prevents DNS-based attacks)
3. **Connection Validation**: Supervisor can validate target hosts before connecting
4. **Audit Trail**: All connection requests pass through supervisor (loggable)
5. **Rate Limiting**: Supervisor can limit connection attempts per session/user

### 5.7 SFTP Listener in vauban-proxy-ssh

Since crates 0.9.64, `vauban-proxy-ssh` accepts SFTP connections from
native clients. It is the second proxy, after `vauban-proxy-iacs`, to
enter its sandbox with a listening socket. The design is described in
[Vauban_SFTP_Architecture_EN(1.1).md](Vauban_SFTP_Architecture_EN(1.1).md);
this section covers what changes in the process model.

**Nothing is bound when the feature is off.** `[ssh.sftp].enabled`
defaults to `false`. No socket is bound, no host key is created and
the proxy starts exactly as before.

**Descriptors, not paths.** With the feature on, the supervisor does
two things before it drops privileges:

| Resource | Prepared by the supervisor | Handed to the proxy as |
|---|---|---|
| Listening socket on `bind_addr` | Bound, set non-blocking, kept for the lifetime of the supervisor | Inherited descriptor, number in `VAUBAN_SFTP_LISTENER_FD` |
| Ed25519 host key at `host_key_path` | Created on first start with mode 0600; a symbolic link at that path is refused | Inherited read-only descriptor, number in `VAUBAN_SFTP_HOST_KEY_FD` |

The proxy reads the host key before it enters the sandbox, then
restricts the listening socket to the rights a listening socket needs
(accept, and the rights its accepted children inherit). On a respawn
the supervisor passes the same socket again and rewinds the host key
descriptor, so the port stays bound across a restart of the proxy.

**No new pipe.** The SFTP exchanges use pipes that already exist:
`Web -> ProxySsh` for address announcements and closes,
`ProxySsh -> Access` for mandate resolution and re-checks,
`ProxySsh -> Vault` for the asset credential and `ProxySsh -> Audit`
for the seal of the journal.

**Broker guard.** The second hop is a socket opened by the TCP broker
of §5.6, on a connect request that carries the session token returned
by `vauban-access`. For `Service::ProxySsh` the broker accepts such a
request only while the SFTP listener is configured or the request
belongs to a terminal session, and it opens the socket to the target
of that session only. A structural check
(`check_sftp_no_direct_socket.sh`) verifies that the SFTP code of the
proxy creates no socket.

**Journal lease.** The file broker leases `session.sftp.jsonl` to
`vauban-proxy-ssh` under the recording directory of the session. It
does not reopen a journal that already holds data, and it refuses the
same file name to a service that is not the SSH proxy.

**Start-up refusals.** With `[ssh.sftp].enabled = true`, the
supervisor stops at start-up when `bind_addr` cannot be parsed, when
`advertised_host` is empty, when a limit is zero or above its
ceiling, or when SSH recording is disabled. `vauban-web` validates
the same section and stops as well.

**Restart coupling.** `vauban-proxy-ssh` stays in the linked restart
group of `vauban-web` (§7.5). A restart of either ends the open SFTP
transfers; mandates are database rows and survive.

---

### 5.8 SQL Listener in vauban-proxy-db

Since crates 0.9.65, `vauban-proxy-db` accepts SSH tunnels from SQL
clients. The design is described in
[Vauban_DB_Architecture_EN(1.0).md](Vauban_DB_Architecture_EN(1.0).md);
this section covers what it adds to the process model.

**Nothing exists when the feature is off.** With
`[ssh.database].enabled = false` the supervisor binds nothing,
creates no host key and starts no child. Enabled, it refuses to
start without `[services.proxy_db]`, with database recording off,
with a bind address another listener uses, or with a CA bundle that
is not a readable PEM file.

**What the child inherits**, opened before privileges are dropped:

| Descriptor | Variable | Note |
|------------|----------|------|
| Listening socket | `VAUBAN_DB_LISTENER_FD` | Bound by the supervisor |
| Host key, read-only | `VAUBAN_DB_HOST_KEY_FD` | Created at the first start |
| CA bundle, read-only | `VAUBAN_DB_CA_BUNDLE_FD` | Only when `ca_cert_file` is set; opened again at each start of the child, so a rotated file is read. `VAUBAN_DB_CA_BUNDLE_EXPECTED` makes the child refuse to start without it |

**What it asks for afterwards.** One outgoing socket per SQL
connection, to the engine or to its SSH gateway, with a token signed
by `vauban-access` that names the destination. The broker refuses
the SQL listener itself, the addresses of the bastion unless
`allow_loopback_targets` admits them for development, and the metadata
services (§5.6.2). And one journal file per SQL connection
from the file broker (§4).

**Not `AccessGuard`.** The SQL proxy does not use the shared RBAC
re-check: it asks `vauban-access` for each tunnel and each SQL
connection with verbs of its own, and `vauban-web` rechecks the open
sessions periodically like any other.

## 6. Database Connections

This section is about Vauban's own PostgreSQL database (`[database]`,
crate `vauban-db`), not about the SQL proxy of §5.8.

### 6.1 Database Access per Service

Only two services maintain direct database connections. All other services operate exclusively via IPC.

| Service | Database Access | Method |
|---------|----------------|--------|
| `vauban-web` | **Direct** (Diesel, connection pool) | Manages users, assets, sessions, groups |
| `vauban-access` | **Direct** (Diesel, optional) | Manages access rules, groups, asset groups |
| `vauban-supervisor` | **Direct** (Diesel, admin commands only) | CLI operations: create-superuser, seed-data, migrate-secrets, migrate-asset-secrets |
| `vauban-auth` | None | Password hashing and LDAPS via a mandatory IPC channel (Web -> Auth). TOTP and JWT stay in vauban-web. |
| `vauban-vault` | None | Key management in memory, no DB, no network |
| `vauban-audit` | None | Recording files via FD passing from supervisor |

All services share a single PostgreSQL user (`vauban`) and the `public` schema. A single `[database]` section in the configuration provides the connection URL.

vauban-web refuses to start unless the IPC channel to vauban-auth is present. Password hashing and LDAPS binds run in vauban-auth. TOTP and JWT stay in vauban-web.

### 6.2 Connection Resilience

After `cap_enter()`, new connections cannot be opened. If a database connection fails:

1. The service logs the error
2. The service exits with code 100 (special "respawn me" code)
3. The supervisor detects the exit and respawns the service **only
   if** that process had already sent a heartbeat, **or** the exit
   code is 100 (recoverable mid-life DB loss can fire before the
   first Pong). Any other exit before the first Pong is a boot
   failure: the supervisor does **not** respawn and does **not**
   restart a linked group.
4. The new service opens a fresh connection

```rust
pub fn get_connection_or_exit(pool: &DbPool) -> DbConnection {
    match pool.get() {
        Ok(conn) => conn,
        Err(e) => {
            tracing::error!("DB connection lost in sandbox mode: {}", e);
            std::process::exit(100);  // Trigger supervisor respawn
        }
    }
}
```

---

## 7. Supervisor and Watchdog

### 7.1 Responsibilities

The `vauban-supervisor` is responsible for:

1. **Pipe Creation**: Creates all 27 pipe pairs (`TOPOLOGY`) before forking
2. **Process Spawning**: Forks and execs child processes with proper privileges
3. **Privilege Dropping**: Children drop to unprivileged users
4. **Watchdog**: Monitors children with bidirectional heartbeat
5. **Respawning**: Restarts crashed children (with rate limiting)
6. **Signal Handling**: Graceful restart on SIGHUP, shutdown on SIGTERM

### 7.2 Heartbeat Protocol

```mermaid
sequenceDiagram
    participant S as Supervisor
    participant C as Child Service

    loop Every 5 seconds
        S->>C: Ping(seq=N)
        C->>S: Pong(seq=N, stats)
    end

    Note over S,C: If no Pong after 3 attempts

    S->>C: SIGTERM
    Note over S: Wait 5 seconds
    alt Still alive
        S->>C: SIGKILL
    end
    S->>S: Respawn child
```

All the services are pinged together and have 2 s to answer, whatever else
they write first: their requests are kept and served, and do not count as a
missed heartbeat. A request is answered only to the process that made it. A
service that missed a heartbeat has 200 ms for the next ones, so a silent one
holds the loop once; its late Pong still counts.

The loop waits for nothing else for long: 2 s for a service told to leave, 3 s
for one that is drained, and an ACME renewal runs beside it, one at a time.

An MCP proxy that is not running (it left before its first heartbeat, or
too many times in the hour) is neither pinged nor restarted. One that runs
and answers no more is restarted with its group within the hourly limit of
§7.4; past it, it is stopped alone. MCP is then off, and web, SSH, RDP and
SQL go on (`vauban-supervisor/src/watchdog.rs`). So is any other service past
its limit.

### 7.3 Service Statistics

Each Pong message includes service health metrics:

```rust
pub struct ServiceStats {
    pub uptime_secs: u64,
    pub requests_processed: u64,
    pub requests_failed: u64,
    pub active_connections: u32,
    pub pending_requests: u32,
}
```

### 7.4 Respawn Rate Limiting

To prevent crash loops, the supervisor limits respawns:

- Maximum 10 respawns per hour per service (runtime crashes after the
  first heartbeat, and exit 100)
- A leaf that exits before its first heartbeat with any code other
  than 100 is **not** respawned (boot fail-closed; issue #40)
- After exceeding the hourly limit, the supervisor **stops calling
  respawn** for that service and logs the refusal. That is the
  operational "degraded" signal -- there is no separate mode flag.
- Manual intervention required

### 7.5 Linked Restart Groups

Services that share inter-process pipes form **linked restart groups**. Overlapping groups are resolved by **transitive closure**: a crash of `web`, `proxy-ssh`, `proxy-rdp`, `proxy-mcp` or `proxy-db` restarts `{web, proxy-ssh, proxy-rdp, proxy-mcp, proxy-db}` together (the optional proxies only when they are started). When a service that has **already heartbeated** crashes, the anonymous Unix pipe connecting them becomes broken. Since new file descriptors cannot be created after `cap_enter()`, all services in the closure must be restarted together to re-establish communication. A process that never reached its main loop (config `EACCES`, missing binary, exit 1 before the first Pong) is a boot failure: the supervisor refuses respawn and **must not** SIGTERM the rest of the group.

The supervisor **owns both ends** of every live topology pipe for its entire lifetime (`shared::pipe_store::PipeStore`). Linked restart calls `PipeStore::replace` on intra-group edges and rebuilds child fd tables only via `derive_service_pipes`. Dropping a local `(IpcChannel, IpcChannel)` map after copying raw fd numbers is forbidden: those numbers are recycled and the next spawn inherits stale or colliding descriptors.

A group is restarted once, whatever the number of its members that left in the same turn of the loop.

The codes 110 to 121 name the peer whose pipe became unreadable (§4.1): the service and that peer are restarted together, with their groups, on a new pipe.

`EXIT_CODE_RESPAWN` (100) is the recover-and-respawn code for: a proxy whose web IPC pipe hits EOF; `vauban-web` when an IPC pump ends without a supervisor shutdown; sandboxed DB connection loss. The supervisor honors 100 even before the first Pong.

#### 7.5.1 Linked Groups

| Group | Services | Shared Pipes |
|-------|----------|--------------|
| Web / SSH / RDP (closure) | `web`, `proxy-ssh`, `proxy-rdp` | Terminal + session data streams |
| Web / MCP | `web`, `proxy-mcp` | MCP control and hop-2 bytes |
| Web / SQL | `web`, `proxy-db` | Mandate addresses, revocations, session reports |

The four pairs declared in `LINKED_RESTART_GROUPS` all contain `web`,
so their closure is one set. A death of the SQL proxy therefore
restarts `vauban-web` and the other proxies with it.

#### 7.5.2 Group Restart Sequence

The diagram shows the two proxies that always run and the SQL proxy
as the one that dies. `proxy-mcp`, when started, is killed and
respawned in the same way.

```mermaid
sequenceDiagram
    participant S as Supervisor
    participant W as vauban-web
    participant P as vauban-proxy-ssh
    participant R as vauban-proxy-rdp
    participant D as vauban-proxy-db

    Note over D: proxy-db crashes
    D->>S: Exit (detected via waitpid)

    S->>S: linked_closure = {web, proxy-ssh, proxy-rdp, proxy-mcp, proxy-db}
    S->>W: SIGTERM / SIGKILL
    S->>P: SIGTERM / SIGKILL
    S->>R: SIGTERM / SIGKILL

    S->>S: PipeStore.replace(every edge inside the closure)
    S->>S: service_pipes = derive_service_pipes()
    S->>P: Respawn with new pipes
    S->>R: Respawn with new pipes
    S->>D: Respawn with new pipes
    S->>W: Respawn with new pipes

    Note over W,D: Supervisor still owns both ends of every live pair
    Note over D: closes in vauban-access what its previous life left open
```

Edges from the closure to a service outside it (`access`, `vault`,
`audit`, `auth`) are not replaced: those services keep running.

#### 7.5.3 Benefits

- **Automatic Recovery**: No manual intervention needed when a linked service crashes
- **Clean State**: Both services start fresh with new pipe connections
- **No Stale Connections**: Eliminates "broken pipe" errors on the surviving service

### 7.6 Boot filesystem layout

On `environment = production` **and** `privsep = true`, the supervisor
parses `pkg/privsep_fs_layout.list` (compile-time `include_str!`) and
**verifies** owner / mode / NFSv4 or POSIX ACEs **before** creating
pipes or forking. It never `chmod` / `chown` / `setfacl` at boot
(same contract as the schema check: no silent repair). A mismatch
aborts with a remediation command (`privsep_fs_apply.sh`). Development
and `privsep = false` skip the check.

`+POST_INSTALL` applies the same catalogue **after** `sed -i` on
`vauban.conf` (a new inode drops ACEs). Operators who `cp` a template
over the live file must re-run apply; they must not expect a
crash-restart loop to "heal" `vb-web` (issue #40).

Staging: [privsep_fs_layout_smoke_test.md](../runbooks/privsep_fs_layout_smoke_test.md).
Linked restart: [linked_restart_smoke_test.md](../runbooks/linked_restart_smoke_test.md).

---

## 8. Supervisor Configuration

### 8.1 Configuration Files

The supervisor is configured via TOML files, supporting two modes:

| Mode | Description | Privilege Separation |
|------|-------------|---------------------|
| Development | All services run as current user | `privsep = false` |
| Production | Each service has dedicated UID/GID | `privsep = true` (default) |

Configuration directory lookup order (`shared::config_dir`):
1. `VAUBAN_CONFIG_DIR` environment variable (if set; must exist)
2. `/usr/local/etc/vauban/` (FreeBSD package path) when present
3. Workspace root `config/` -- **debug builds only** (never in `--release` / packaged binaries)

The FreeBSD rc.d script exports `VAUBAN_CONFIG_DIR=${vauban_config}`
(default `/usr/local/etc/vauban`) before starting the supervisor. `just run`
and `just validate` export `VAUBAN_CONFIG_DIR` to the repository `config/`
for local and staging runs. This prevents a leftover source-tree
`config/vauban.conf` from shadowing the packaged file (issue #38).

In development, files are layered: `default.toml` + `development.toml` (overrides). In production, `vauban.conf` is a single self-contained file.

### 8.2 Development Configuration

Top-level fields (`environment`, `bin_path`) are at the TOML root. Watchdog settings are directly in `[supervisor]` (no sub-section).

```toml
# config/default.toml (base values)
environment = "development"
bin_path = "./target/debug"

[supervisor]
privsep = false
heartbeat_interval_secs = 5
heartbeat_timeout_secs = 2
max_missed_heartbeats = 3
max_respawns_per_hour = 10
drain_timeout_secs = 30

[services.audit]
name = "vauban-audit"
binary = "vauban-audit"

[services.vault]
name = "vauban-vault"
binary = "vauban-vault"

# ... other services (access, auth, proxy_ssh, proxy_rdp, web,
#     and the optional proxy_iacs, proxy_mcp, proxy_db, mailer)

[logging]
level = "info"
format = "text"
```

The `development.toml` overlay overrides only what differs:

```toml
# config/development.toml
environment = "development"
bin_path = "./target/debug"

[supervisor]
privsep = false

[logging]
level = "debug"
```

### 8.3 Production Configuration

```toml
# /usr/local/etc/vauban/vauban.conf (self-contained)
bin_path = "/usr/local/libexec/vauban"

[supervisor]
heartbeat_interval_secs = 5
heartbeat_timeout_secs = 2
max_missed_heartbeats = 3
max_respawns_per_hour = 10
drain_timeout_secs = 30

[services.audit]
name = "vauban-audit"
binary = "vauban-audit"
uid = 901
gid = 901

[services.vault]
name = "vauban-vault"
binary = "vauban-vault"
uid = 902
gid = 902

[services.access]
name = "vauban-access"
binary = "vauban-access"
uid = 903
gid = 903

[services.auth]
name = "vauban-auth"
binary = "vauban-auth"
uid = 904
gid = 904

[services.proxy_ssh]
name = "vauban-proxy-ssh"
binary = "vauban-proxy-ssh"
uid = 905
gid = 905

[services.proxy_rdp]
name = "vauban-proxy-rdp"
binary = "vauban-proxy-rdp"
uid = 906
gid = 906

[services.web]
name = "vauban-web"
binary = "vauban-web"
uid = 907
gid = 907

[services.proxy_iacs]
name = "vauban-proxy-iacs"
binary = "vauban-proxy-iacs"
uid = 908
gid = 908

[services.mailer]
name = "vauban-mailer"
binary = "vauban-mailer"
uid = 909
gid = 909

[services.proxy_mcp]
name = "vauban-proxy-mcp"
binary = "vauban-proxy-mcp"
uid = 910
gid = 910

[services.proxy_db]
name = "vauban-proxy-db"
binary = "vauban-proxy-db"
uid = 911
gid = 911
```

### 8.4 FreeBSD User/Group Setup

Prefer the package scripts (`pkg/+PRE_INSTALL`): they create the
canonical `vb-*` logins with fixed UIDs **901–911**. Manual creation
(lab only) mirrors that map:

```sh
# Canonical package account names (hyphenated vb-* logins)
#   vb-audit 901  vb-vault 902  vb-access 903  vb-auth 904
#   vb-ssh 905    vb-rdp 906    vb-web 907     vb-iacs 908
#   vb-mailer 909 vb-mcp 910    vb-db 911
for pair in \
    "vb-audit:901:vauban-audit" \
    "vb-vault:902:vauban-vault" \
    "vb-access:903:vauban-access" \
    "vb-auth:904:vauban-auth" \
    "vb-ssh:905:vauban-proxy-ssh" \
    "vb-rdp:906:vauban-proxy-rdp" \
    "vb-web:907:vauban-web" \
    "vb-iacs:908:vauban-proxy-iacs" \
    "vb-mailer:909:vauban-mailer" \
    "vb-mcp:910:vauban-proxy-mcp" \
    "vb-db:911:vauban-proxy-db"
do
    name=${pair%%:*}; rest=${pair#*:}; id=${rest%%:*}; svc=${rest#*:}
    pw groupadd -n "$name" -g "$id" 2>/dev/null || true
    pw useradd -n "$name" -u "$id" -g "$id" \
        -d /nonexistent -s /usr/sbin/nologin \
        -c "Vauban ${svc} service" 2>/dev/null || true
done
```

---

## 9. Graceful Restart

### 9.1 No Hot-Reload Policy

Configuration changes require a full graceful restart. Hot-reload is avoided because:

- Increased complexity and attack surface
- Risk of inconsistent state during transitions
- Difficult to audit and debug

### 9.2 Restart Sequence

```mermaid
sequenceDiagram
    participant Admin
    participant S as Supervisor
    participant C as Children

    Admin->>S: SIGHUP
    S->>S: Load and validate new config
    alt Config invalid
        S->>S: Log error, ignore SIGHUP
    else Config valid
        S->>C: Drain message
        C->>S: DrainComplete
        Note over C: Stop accepting new requests
        Note over C: Complete in-flight requests
        S->>S: Wait for drain (timeout: 30s)
        S->>C: Shutdown
        S->>S: Spawn new children with new config
    end
```

### 9.3 Drain Behavior

- **vauban-web**: Stops accepting new HTTP connections, completes pending requests
- **vauban-proxy-ssh/rdp**: Stops accepting new sessions, waits for active sessions to complete
- **vauban-proxy-db**: Closes its tunnels; each SQL connection ends with its journal closed and sealed
- **Other services**: Immediately report DrainComplete (stateless)

---

## 10. Startup Sequence

### 10.1 Boot Order

Services are started in dependency order (`SupervisorConfig::startup_order`,
eleven keys; optional leaves are skipped when their master switch is off):

1. `vauban-audit` - No dependencies
2. `vauban-vault` - No internal dependencies
3. `vauban-access` - No internal dependencies
4. `vauban-auth` - Depends on access, vault
5. `vauban-proxy-ssh` - Depends on access, vault, audit
6. `vauban-proxy-rdp` - Depends on access, vault, audit
7. `vauban-proxy-iacs` - Depends on access, audit (gated on `industrial.enabled`)
8. `vauban-proxy-mcp` - Depends on access, vault, audit (gated on `mcp.enabled`)
9. `vauban-proxy-db` - Depends on access, vault, audit (gated on `ssh.database.enabled`)
10. `vauban-web` - Depends on auth, access, vault, audit
11. `vauban-mailer` - Sealed SMTP outbox leaf (gated on `mailer.enabled`).

### 10.2 Startup Diagram

```mermaid
gantt
    title Service Startup Sequence
    dateFormat X
    axisFormat %s

    section Phase 1
    vauban-supervisor     :0, 1
    
    section Phase 2
    vauban-audit          :1, 2
    vauban-vault          :1, 2
    vauban-access         :1, 2
    
    section Phase 3
    vauban-auth           :2, 3
    
    section Phase 4
    vauban-proxy-ssh      :3, 4
    vauban-proxy-rdp      :3, 4
    vauban-proxy-iacs     :3, 4
    vauban-proxy-mcp      :3, 4
    vauban-proxy-db       :3, 4
    
    section Phase 5
    vauban-web            :4, 5

    section Phase 6
    vauban-mailer         :5, 6
```

### 10.3 FreeBSD rc.d Integration

The supervisor integrates with FreeBSD's rc.d system:

```sh
#!/bin/sh
# /usr/local/etc/rc.d/vauban

. /etc/rc.subr

name="vauban"
rcvar="vauban_enable"
command="/usr/local/bin/vauban-supervisor"
pidfile="/var/run/vauban.pid"

load_rc_config $name
run_rc_command "$1"
```

---

## 11. Architecture Decisions

### 11.1 Summary of Key Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| IPC Mechanism | Unix Pipes | Maximum performance, no network exposure |
| Sandboxing | `shared::sandbox`: Capsicum (FreeBSD, production); Landlock + seccomp (Linux); pledge + unveil (OpenBSD); no-op only on other OS when `BestEffort` | One profile, OS-specific commit. See §5.4 |
| Async Runtime | Tokio (web + proxies) | Required for bidirectional streams |
| Configuration Reload | Graceful restart | Simpler, more auditable |
| Database Connections | Separate per service | Principle of least privilege |
| Heartbeat | Bidirectional | Reliable failure detection |
| Process Manager | Custom supervisor | FreeBSD integration, full control |
| Linked Restarts | Group-based | Automatic IPC pipe recovery |

### 11.2 Security Benefits

1. **Privilege Separation**: Each service runs as a different unprivileged user
2. **OS sandbox**: FreeBSD Capsicum is the production wall. Linux (Landlock + seccomp) and OpenBSD (pledge + unveil) commit the same `SandboxProfile`. A no-op boot is refused when the profile is `Required`
3. **No Network Between Services**: Pipes cannot be accessed remotely
4. **Minimal Dependencies**: Reduced attack surface
5. **Separate Database Users**: Compromised service has limited database access

### 11.3 Performance Benefits

1. **Zero Network Overhead**: No TCP/TLS between services
2. **Efficient Serialization**: bincode is faster than Protobuf
3. **Direct Communication**: No routing through supervisor
4. **Synchronous Services**: Predictable latency, no async overhead

### 11.4 Operational Benefits

1. **Single Machine Deployment**: Simplified operations for appliance model
2. **Automatic Recovery**: Supervisor respawns crashed services
3. **Graceful Upgrades**: SIGHUP triggers controlled restart
4. **Health Monitoring**: Built-in heartbeat and statistics

---

## Appendix A: Workspace Structure

```
Vauban/
├── Cargo.toml                    # Workspace root
├── shared/                       # Shared IPC library
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── messages.rs           # IPC message types
│       ├── ipc.rs                # Pipe utilities, SCM_RIGHTS
│       └── sandbox/              # enter_sandbox: Capsicum, Landlock+seccomp, pledge+unveil, no-op
├── vauban-db/                    # Shared Diesel schema, migrations
│   ├── Cargo.toml
│   ├── diesel.toml
│   ├── migrations/
│   └── src/
│       ├── lib.rs
│       └── schema.rs             # Diesel table! macros (single source of truth)
├── vauban-supervisor/            # Process manager
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs               # Supervisor, watchdog, signal handling
│       ├── config.rs             # Configuration loading and structs
│       ├── admin.rs              # CLI admin commands (create-superuser, seed-data, etc.)
│       └── acme.rs               # ACME certificate renewal logic
├── vauban-web/                   # Web interface (Tokio)
│   ├── Cargo.toml
│   └── src/                      # ~125 source files (handlers, IPC, middleware, models, etc.)
│       ├── main.rs
│       └── lib.rs
├── vauban-auth/                  # Authentication (Argon2id hashing)
├── vauban-access/                # RBAC (Casbin) + instance-level access rules
├── vauban-vault/                 # Secrets management (in-memory keys, no DB)
├── vauban-audit/                 # Audit logging, session recording
├── vauban-proxy-ssh/             # SSH proxy (russh)
├── vauban-proxy-rdp/             # RDP proxy (IronRDP, H.264)
├── vauban-proxy-iacs/            # IACS / EWS tunnel proxy
├── vauban-proxy-mcp/             # Model Context Protocol proxy
├── vauban-proxy-db/              # SQL proxy (MySQL, MariaDB, PostgreSQL)
├── vauban-mailer/                # Sealed SMTP outbox drainer
└── config/                       # TOML configuration files
```

---

## Appendix B: Message Flow Examples

### B.1 User Login Flow

```mermaid
sequenceDiagram
    participant U as User Browser
    participant W as vauban-web
    participant A as vauban-auth
    participant R as vauban-access
    participant Au as vauban-audit

    U->>W: POST /login (username, password)
    W->>A: AuthRequest
    A->>R: RbacCheck (user roles)
    R->>A: RbacResponse (roles)
    A->>W: AuthResponse (success)
    W->>Au: AuditEvent (AuthSuccess)
    Au->>W: AuditAck
    W->>U: 200 OK + Session Cookie
```

### B.2 SSH Session Flow (Web Terminal)

This diagram shows the complete flow including TCP connection brokering for sandboxed proxies:

```mermaid
sequenceDiagram
    participant U as User Browser
    participant W as vauban-web
    participant S as vauban-supervisor
    participant P as vauban-proxy-ssh
    participant R as vauban-access
    participant V as vauban-vault
    participant Au as vauban-audit
    participant T as Target Server

    U->>W: Click "Connect" on SSH asset
    
    Note over W,S: TCP Connection Brokering (Capsicum support)
    W->>S: TcpConnectRequest(session_id, host, port)
    S->>S: DNS Resolution
    S->>T: TCP connect
    T->>S: Connection established
    S->>P: send_fd(connected_socket) via SCM_RIGHTS
    S->>W: TcpConnectResponse(success)
    
    Note over W,P: SSH Session Setup
    W->>W: Read expected_host_key from connection_config
    W->>P: SshSessionOpen(expected_host_key) via IPC pipe
    P->>P: Retrieve pre-connected FD for session_id
    P->>R: AccessCheck (user, target, ssh)
    R->>P: AccessResponse (allowed)
    P->>V: VaultGetCredential (target)
    V->>P: VaultCredentialResponse (SSH key/password)
    P->>T: SSH Handshake (over pre-connected socket)
    
    Note over P,T: Host Key Verification
    T-->>P: Server public key
    P->>P: Compare with expected_host_key
    alt Key matches or no key stored
        P->>Au: AuditEvent (SessionStart)
        P->>W: SshSessionOpened (success)
        W->>U: Redirect to /sessions/terminal/{id}
        U->>W: WebSocket connect
    else Key MISMATCH
        P->>Au: AuditEvent (AccessDenied, host key mismatch)
        P->>W: SshSessionOpened (success=false, "host key mismatch")
        W->>U: Error: possible MITM attack
    end
    
    loop Terminal Session
        U->>W: Terminal input (WebSocket)
        W->>P: SshData (via IPC pipe)
        P->>T: SSH Data
        T->>P: SSH Response
        P->>W: SshData (via IPC pipe)
        W->>U: Terminal output (WebSocket)
        P->>P: Append asciinema event on recording FD (shared::recording_fd)
    end
    
    U->>W: Disconnect
    W->>P: SshSessionClose
    P->>Au: AuditEvent (SessionEnd)
```

#### B.2.1 SSH Host Key Fetch Flow

This diagram shows the optional flow for retrieving and storing a server's SSH host key
(triggered from the asset detail page via the "Fetch Host Key" button):

```mermaid
sequenceDiagram
    participant U as Admin Browser
    participant W as vauban-web
    participant S as vauban-supervisor
    participant P as vauban-proxy-ssh
    participant T as Target Server
    participant DB as PostgreSQL

    U->>W: POST /assets/{uuid}/fetch-host-key (HTMX)
    W->>W: Verify staff/superuser & asset type == SSH
    
    Note over W,S: TCP Connection Brokering
    W->>S: TcpConnectRequest(fetch-hostkey-{id}, host, port)
    S->>T: TCP connect
    S->>P: send_fd via SCM_RIGHTS
    S->>W: TcpConnectResponse(success)
    
    Note over W,P: Host Key Retrieval
    W->>P: SshFetchHostKey(host, port)
    P->>T: SSH handshake (key exchange only)
    T-->>P: Server public key
    P->>P: Extract OpenSSH format + SHA-256 fingerprint
    P-->>W: SshHostKeyResult(key, fingerprint)
    
    W->>DB: UPDATE assets SET connection_config.ssh_host_key = key
    W-->>U: HTMX fragment with fingerprint display
```

### B.3 RDP Session Flow (Desktop Viewer)

This diagram shows the complete RDP session flow including TCP connection brokering, H.264 video streaming, and input forwarding. For the full RDP implementation details, see [Vauban_RDP_Architecture_EN(1.0).md](Vauban_RDP_Architecture_EN(1.0).md).

```mermaid
sequenceDiagram
    participant U as User Browser
    participant W as vauban-web
    participant S as vauban-supervisor
    participant P as vauban-proxy-rdp
    participant T as RDP Server

    U->>W: Click "Connect" on RDP asset

    Note over W,S: TCP Connection Brokering (Capsicum support)
    W->>S: TcpConnectRequest(session_id, host, 3389, ProxyRdp)
    S->>S: DNS Resolution
    S->>T: TCP connect
    T->>S: Connection established
    S->>P: send_fd(connected_socket) via SCM_RIGHTS
    S->>W: TcpConnectResponse(success)

    Note over W,P: RDP Session Setup
    W->>P: RdpSessionOpen(session_id, credentials, resolution)
    P->>P: Retrieve pre-connected FD for session_id
    P->>T: RDP Handshake (TLS + CredSSP/NLA)
    T->>P: Connection established
    P->>W: RdpSessionOpened(success, desktop_width, desktop_height)
    W->>U: Redirect to /sessions/rdp/{id}

    U->>W: WebSocket connect
    W->>P: RdpSetVideoMode(enabled=true)

    loop Desktop Session
        T->>P: RDP display updates
        P->>P: H.264 encode (OpenH264)
        P->>W: RdpVideoFrame(NAL units) via IPC
        W->>U: Binary WebSocket (H.264 frames)
        U->>U: WebCodecs VideoDecoder -> Canvas

        U->>W: Mouse/keyboard input (WebSocket)
        W->>P: RdpInput(MouseMove/KeyDown/...) via IPC
        P->>T: RDP input PDU
    end

    opt User resizes browser window
        U->>W: RdpResize(width, height)
        W->>P: RdpResize via IPC
        P->>T: DisplayControl dynamic resize
        T->>P: Deactivation-Reactivation sequence
        P->>W: RdpDesktopResize(new_width, new_height)
    end

    U->>W: Disconnect
    W->>P: RdpSessionClose
```

---
