<p align="center">
  <picture>
    <source
      media="(prefers-color-scheme: dark)"
      srcset="docs/logos/Vauban-cybersec-dark.svg"
    />
    <img
      src="docs/logos/Vauban-cybersec.svg"
      alt="Vauban"
      width="420"
    />
  </picture>
</p>

# Vauban

**A fortified bastion for privileged access management, built in Rust.**

Vauban is an open-source security bastion, developed in Rust, designed to protect and control access to critical infrastructure across enterprise, industrial, and defense environments. Its architecture leverages proven, cutting-edge technologies: privilege separation inspired by OpenSSH and Capsicum sandboxing, a confinement mechanism developed with funding from DARPA (U.S. Department of Defense). The solution includes multi-factor authentication (MFA), role-based access control (RBAC), full session recording, sealed SMTP notifications, and real-time monitoring of SSH, RDP, IACS (industrial tunnel), MCP, and SQL (MySQL, MariaDB, PostgreSQL) connections. Free and sovereignty-friendly, Vauban meets the traceability and audit requirements of sensitive environments while offering an open-source alternative to proprietary solutions.

## Project Structure

```
vauban-supervisor/    # Process orchestrator, watchdog, signal handling
vauban-web/           # HTTPS server, REST API, WebSocket handlers, frontend
vauban-web-evidence/  # Inspect Capture analyzer + recording integrity hydrator
vauban-auth/          # Authentication, MFA, SSO, LDAP integration
vauban-access/        # Access control, groups, and instance-level authorization (Casbin)
vauban-vault/         # Secrets management, encryption/decryption service
vauban-audit/         # Audit logging, session recording
vauban-mailer/        # Sealed SMTP outbox drainer (Capsicum leaf)
vauban-proxy-ssh/     # SSH protocol proxy (russh): web terminal and SFTP listener
vauban-proxy-rdp/     # RDP protocol proxy (IronRDP, H.264 encoding)
vauban-proxy-iacs/    # Industrial Automation and Control Systems (IACS) protocols proxy
vauban-proxy-mcp/     # Model Context Protocol (MCP) protocol proxy
vauban-mcp/           # MCP stdio shim run on the agent's side (a client binary, not supervised)
vauban-proxy-db/      # SQL proxy for native clients (MySQL, MariaDB, PostgreSQL)
vauban-db/            # Vauban's own database: Diesel schema, migrations (a library, not the SQL proxy)
shared/               # IPC protocol, message types, common utilities
config/               # TOML configuration files
docs/                 # Technical architecture documentation
```

## Features

- **Secure Authentication**: Session cookies (JWT) with mandatory MFA (TOTP) for
  the web UI; optional LDAPS directory bind; scoped API keys (`vbn_…`) for
  machine-to-machine `/api/v1/*` access
- **RBAC Integration**: Role-based access control via IPC (Casbin), composed with
  role invariants and per-session access checks
- **Asset Management**: SSH, RDP, IACS, MCP, MySQL / MariaDB and PostgreSQL
  assets with admin/user URL zones
- **Session Management**: Track, record, and monitor proxy sessions (SSH asciicast,
  RDP fMP4, IACS PCAP bundles, SFTP request journals, SQL statement journals)
- **SQL for Native Clients**: DBeaver, DataGrip, `psql`, `mysql` or `mariadb`
  reach a MySQL, MariaDB or PostgreSQL asset through an SSH tunnel to Vauban,
  opened with a short-lived secret displayed once after a TOTP code. Vauban signs
  in to the database with the vault credential, over verified TLS or through an
  SSH gateway, and journals every statement with its values masked and the
  outcome of each transaction
- **SFTP for Native Clients**: FileZilla, WinSCP, or OpenSSH `sftp` reach an SSH
  asset through Vauban with a one-time mandate issued after a TOTP code; no asset
  credential leaves the bastion, and every request is journaled with a BLAKE3
  hash of the files transferred
- **Live Session Monitoring** (on by default): an operator holding
  `sessions:observe` watches a running SSH or RDP session read-only, after
  stating a reason; the session owner sees a notice for as long as it lasts,
  and every view is journaled before the first image is shown
- **IACS Tunnel**: EWS-facing SSH local-forward proxy with protocol-aware Inspect
  Capture for industrial recordings
- **MCP Proxy**: Agent tool-call proxy with a frozen allow-list, Mission Seal (a
  human approves the plan, then every drift is refused), and JSONL recording
- **Vault Secrets**: Organizational secrets manager (web admin + M2M API with
  asset provenance)
- **Notifications**: Sealed Capsicum mailer leaf drains the SMTP outbox via
  supervisor-brokered TCP
- **Post-Quantum Cryptography**: Hybrid classical + PQ crypto in the SSH stack
  (russh / ml-kem)
- **Type Safety**: Compile-time verified SQL queries (Diesel) and templates (Askama)

## Technology Stack

- **Web Framework**: Axum
- **Database**: PostgreSQL with Diesel ORM
- **Cache**: in-process no-op (no external cache server)
- **Templates**: Askama (compile-time verified)
- **IPC**: Unix pipes between services; `SCM_RIGHTS` FD brokering for TCP /
  recording / LDAPS / SMTP
- **Authentication**: Session JWT (web), scoped API keys (M2M), Argon2id, TOTP,
  optional LDAPS

## Security

This application follows strict security practices:

- No `unwrap()` in production code paths
- All user input validated with `validator` crate
- Secrets managed with `secrecy` and `zeroize`
- Post-quantum cryptography ready
- Privilege separation via Unix pipes IPC
- Comprehensive audit logging

## Documentation

Detailed technical architecture documents are available in [`docs/technical/`](docs/technical/):

| Document | Description |
|----------|-------------|
| [Privilege Separation Architecture](docs/technical/Vauban_Privsep_Architecture_EN(1.5).md) | Process model, IPC protocol, Capsicum sandboxing, supervisor design, inherited listeners (IACS, SFTP, SQL) |
| [Vault Architecture](docs/technical/Vauban_Vault_Architecture_EN(1.2).md) | Cryptographic design, key management, threat model, Vault Secrets (org secrets manager, M2M API, asset provenance) |
| [RDP Session Architecture](docs/technical/Vauban_RDP_Architecture_EN(1.0).md) | H.264 encoding, WebCodecs decoding, dynamic resolution, input pipeline |
| [RDP Kerberos Authentication Modes](docs/technical/Vauban_RDP_Kerberos_Modes_EN(1.0).md) | Three Kerberos NLA modes (`kerberos`, `kerberos_restricted_admin`, `kerberos_remote_guard`): what each sends to the target, session network identity, and how to choose |
| [OpenH264 AVX2 Optimizations](docs/technical/Vauban_OpenH264_AVX2_Optimizations_EN(1.1).md) | AVX2 build flag and custom assembly for SAD and intra prediction, with measured encoder gains |
| [ACME TLS Certificate Architecture](docs/technical/Vauban_ACME_TLS_Architecture_EN(1.0).md) | Automatic certificate renewal, TLS-ALPN-01, zero-downtime rotation |
| [Session Recording Architecture](docs/technical/Vauban_Recording_Architecture_EN(1.11).md) | RDP segmented fMP4 + SSH asciicast v2 + SFTP request journal (`sftp-jsonl-v1`) + SQL statement journals (`postgres-jsonl-v1`, `mysql-jsonl-v1`) + IACS PCAP bundle (`pcap-bundle`) with synthetic L3/L4 (Wireshark-compatible); IACS gzip+BLAKE3 in audit; input redaction, DASH/asciinema playback, ZIP download |
| [IAM Architecture](docs/technical/Vauban_IAM_Architecture_EN(1.2).md) | Three-layer authorization (Casbin / `PermissionContext`, role invariants, session access), Argon2id auth service, JIT approval audit & separation of duties, `sftp` protocol and SFTP mandates, `mysql` / `postgres` protocols and SQL mandates |
| [LDAPS Auth Architecture](docs/technical/Vauban_LDAPS_Auth_Architecture_EN(1.1).md) | Directory-backed login, LDAPS bind via vauban-auth, JIT provisioning, User Group aggregation (`resolve` / `static` / `match` mapping file), anti-downgrade |
| [AccessGuard Architecture](docs/technical/Vauban_AccessGuard_Architecture_EN(1.1).md) | Shared `shared::access_guard` defense-in-depth RBAC re-check gate (fail-closed, 10s timeout, RAII pending-map); signed session token (Ed25519 + ML-DSA-65, issued by `vauban-access` alone) |
| [IACS Proxy Architecture](docs/technical/Vauban_IACS_Proxy_Architecture_EN(1.1).md) | EWS-facing russh sshd, per-asset target resolution, Capsicum-aware FD passing (listener + Ed25519 host key), anti-SSRF supervisor broker, signed session-token gate, boot Snapshot resync |
| [IACS Inspect Capture](docs/technical/Vauban_IACS_Inspect_Capture_EN(1.1).md) | Admin-only inline PCAP analyzer for IACS recordings: industrial-protocol-aware dissectors (Modbus/TCP, IEC-104, OPC-UA, PROFINET, passthrough), bounded TCP reassembly, tree<->hex bidirectional highlight, server-rendered HTMX + Tailwind, no inline JavaScript |
| [MCP Architecture](docs/technical/Vauban_MCP_Architecture_EN(1.1).md) | Fourth asset type: `vauban-proxy-mcp` L7 JSON-RPC PEP (POST `/mcp`), frozen allow-list, Mission Seal CheckStep, JSONL recording, supervisor-brokered upstream TCP |
| [SFTP Architecture](docs/technical/Vauban_SFTP_Architecture_EN(1.1).md) | SFTP for native clients (FileZilla, WinSCP, OpenSSH): SSH listener in `vauban-proxy-ssh` limited to the `sftp` subsystem, one-time mandate issued after TOTP, `sftp` access-rule protocol, supervisor-brokered second hop, per-request journal with BLAKE3 content hashes |
| [SQL Access Architecture](docs/technical/Vauban_DB_Architecture_EN(1.0).md) | SQL for native clients: SSH listener in `vauban-proxy-db` limited to `direct-tcpip`, mandate issued after TOTP, `mysql` and `postgres` access-rule protocols, three routes to the engine (direct TLS, SSH gateway with TLS, SSH gateway loopback), one protocol adapter per engine, per-connection statement journal with masking, stable codes and limits |
| [Live Session Monitoring Architecture](docs/technical/Vauban_Live_Session_Monitoring_Architecture_EN(1.0).md) | Live view of SSH and RDP sessions (`[live_observation]`, delivered switched on): announced to the session owner, passive by construction, fanned out inside `vauban-web`, `sessions:observe` permission, reason and four audit events, terminal state and RDP complete picture rebuilt on the server, fail-closed re-check |

User guides are in [`docs/user/`](docs/user/): [SQL access](docs/user/Vauban_DB_User_Guide_EN.md),
[SFTP](docs/user/Vauban_SFTP_User_Guide_EN.md), [MCP](docs/user/Vauban_MCP_User_Guide_EN.md),
[live session monitoring](docs/user/Vauban_Live_Session_Monitoring_User_Guide_EN.md),
[provisioning assets with the API](docs/user/Vauban_Provisioning_API_User_Guide_EN.md)
and [capacity planning](docs/user/Vauban_Capacity_Planning_EN.md). Operator
procedures are in [`docs/runbooks/`](docs/runbooks/).

## Security Model

Vauban's security is built on defense in depth:

1. **Process isolation**: Each service runs under a dedicated UID with no shared memory
2. **Capsicum confinement**: After initialization, processes cannot open files, create sockets, or access the filesystem
3. **Credential isolation**: Encryption keys are confined to `vauban-vault`; secrets are encrypted at rest in PostgreSQL and only decrypted transiently for session establishment, wrapped in zeroize-on-drop memory
4. **Network brokering**: Sandboxed proxies cannot establish TCP connections directly; the supervisor brokers all outbound connections via `SCM_RIGHTS` file descriptor passing
5. **Memory safety**: Rust's ownership model prevents buffer overflows, use-after-free, and data races
6. **Secret hygiene**: Environment variables destroyed after reading, `SensitiveString` zeroized on drop

## Building

### Prerequisites

- Rust 1.98+ (edition 2024)
- [just](https://github.com/casey/just) command runner
- NASM (for OpenH264 assembly compilation)
- PostgreSQL 18+
- FreeBSD (for Capsicum sandbox; builds on macOS/Linux without sandboxing)

### Build

```bash
# Full validation cycle (lint + clippy + test)
just validate

# Build all crates (debug)
just build

# Build release binaries (optimized, LTO, stripped)
just release

# Run all tests
just test

# Run clippy lints
just clippy
```

### Run

```bash
# Start all services via the supervisor
just run
```

The supervisor reads `config/default.toml`, forks child processes, sets up IPC
pipes, drops privileges, and enters the watchdog loop. By default that is
**7** always-on services (`vauban-web`, `vauban-auth`, `vauban-access`,
`vauban-vault`, `vauban-audit`, `vauban-proxy-ssh`, `vauban-proxy-rdp`).
Four more are started only when their section is enabled: `vauban-mailer`
(`[mailer]`), `vauban-proxy-iacs` (`[industrial]`), `vauban-proxy-mcp`
(`[mcp]`) and `vauban-proxy-db` (`[ssh.database]`) -- up to 11 children
under `vauban-supervisor`. The other directories of the workspace
(`shared`, `vauban-db`, `vauban-web-evidence`) are libraries, and
`vauban-mcp` is a client binary the supervisor does not start.

## Configuration

VAUBAN uses two distinct configuration strategies depending on how the binary
is compiled. The build profile (`--release` or not) determines the behavior
**at compile time** -- there is no runtime switch.

### Build Profiles

| | Debug (`just build`) | Release (`just release`) |
|---|---|---|
| **Environment** | Configurable via `VAUBAN_ENVIRONMENT` | Always **Production** |
| **Default env** | `development` | `production` |
| **`VAUBAN_ENVIRONMENT`** | Functional | **Ignored** (not compiled in) |
| **Config files** | `default.toml` + `{env}.toml` + `local.toml` | `vauban.conf` only |
| **Config directory** | `config/` (workspace root) | `/usr/local/etc/vauban/` |

### Debug Build (Development)

Configuration files are layered in this order:

```
config/
├── default.toml      # Base values shared across environments
├── development.toml  # Development overrides (default)
├── testing.toml      # Testing overrides (cargo test)
└── local.toml        # Personal overrides (gitignored, optional)
```

You can switch the environment with `VAUBAN_ENVIRONMENT`:

```bash
export VAUBAN_ENVIRONMENT=development  # default when absent
export VAUBAN_ENVIRONMENT=testing      # used by cargo test
export VAUBAN_ENVIRONMENT=production   # loads vauban.conf even in debug
```

### Release Build (Production)

The release binary loads a **single** self-contained configuration file:

```
/usr/local/etc/vauban/vauban.conf
```

`VAUBAN_ENVIRONMENT` is compiled out and has no effect. This guarantees that
a production binary always runs in production mode, regardless of the
runtime environment.

### Configuration Directory Lookup

Both profiles resolve the config directory in this order:

1. `VAUBAN_CONFIG_DIR` environment variable (if set; must exist)
2. `/usr/local/etc/vauban/` (FreeBSD package path) when present
3. Workspace root `config/` -- **debug builds only**

Release / packaged binaries never fall back to a compile-time workspace
`config/` path. The FreeBSD rc.d script exports
`VAUBAN_CONFIG_DIR=${vauban_config}` (default `/usr/local/etc/vauban`).
`just run` and `just validate` export `VAUBAN_CONFIG_DIR` to the repo
`config/` for local and staging use.

### Secret Key

The application secret key can be set in three ways (highest priority first):

1. **Environment variable** (cleared from memory after reading):
```bash
export VAUBAN_SECRET_KEY=$(openssl rand -base64 32)
```

2. **`local.toml`** (debug builds, gitignored):
```toml
secret_key = "your-secure-random-key-here"
```

3. **`vauban.conf`** (release builds, managed by `+POST_INSTALL`):
```toml
secret_key = "generated-at-install-time"
```

### Cache

Vauban uses an in-process no-op cache and depends on no external cache
server. The `[cache]` section only carries placeholders for a future
in-memory backend:

```toml
[cache]
enabled = false
default_ttl_secs = 3600
```

**Note**: cache operations are no-ops today (reads always miss); the rate
limiter is fully in-memory and single-process.

## Database Setup

1. Install Diesel CLI:
```bash
cargo install diesel_cli --no-default-features --features postgres
```

2. Create the database:
```bash
createdb vauban
psql -c "CREATE USER vauban WITH PASSWORD 'vauban';"
psql -c "GRANT ALL PRIVILEGES ON DATABASE vauban TO vauban;"
psql -U postgres -d vauban -c "GRANT ALL ON SCHEMA public TO vauban; ALTER SCHEMA public OWNER TO vauban;"
```

3. Run migrations:
```bash
diesel migration run --database-url postgresql://vauban:vauban@localhost/vauban
```

**Note**: Database URL is configured in `config/default.toml`. Adjust credentials as needed.

## CLI Utilities

VAUBAN CLI administration is centralized in the supervisor binary.
All utilities load their database configuration from `config/*.toml` (same as the main application).

### Create Superuser

Create the initial superuser account:

```bash
# Production (release binary)
vauban-supervisor create-superuser

# Development (supervisor is default-members)
just run -- create-superuser
```

### Reset Password

Reset a user's password:

```bash
# Production
vauban-supervisor reset-password <username>

# Development
just run -- reset-password <username>
```

### Reset 2FA

Disable two-factor authentication for a user (the only way to disable MFA):

```bash
# Production
vauban-supervisor reset2fa <username>

# Development
just run -- reset2fa <username>
```

### Seed Data

Populate the database with sample data for development:

```bash
# Production
vauban-supervisor seed-data

# Development
just run -- seed-data
```

### Migrate Secrets

Batch-encrypt all plaintext secrets in the database using vauban-vault's keyring.
This tool encrypts TOTP secrets and SSH credentials that would otherwise be stored in plaintext.

```bash
# Preview what would be migrated (no changes made)
vauban-supervisor migrate-secrets --dry-run
# or in development:
just run -- migrate-secrets --dry-run

# Run the migration
vauban-supervisor migrate-secrets
# or in development:
just run -- migrate-secrets
```

**Prerequisites**:
- The master key must be available at `/var/vauban/vault/master.key` (or set
  `VAUBAN_VAULT_MASTER_KEY_PATH`). On FreeBSD, `pkg install` creates it via
  `+POST_INSTALL` when absent (`root:vb-vault`, mode `0440`).
- The key version file at `/var/vauban/vault/key_version` (optional, defaults to 1)

**Environment variables**:

| Variable | Default | Description |
|----------|---------|-------------|
| `VAUBAN_VAULT_MASTER_KEY_PATH` | `/var/vauban/vault/master.key` | Path to the 32-byte master key |
| `VAUBAN_VAULT_KEY_VERSION` | Read from file | Override key version (must be >= 1) |
| `VAUBAN_VAULT_KEY_VERSION_PATH` | `/var/vauban/vault/key_version` | Path to key version file |

The tool is **idempotent**: already-encrypted values (`v{N}:...` format) are skipped automatically.
The `--dry-run` flag is recommended before any production migration.

**What it migrates**:
- `users.mfa_secret` - TOTP secrets
- `assets.connection_config` - the secrets of every asset, as
  `migrate-asset-secrets` does

### Migrate Asset Secrets

Encrypt the secrets of assets again, each in the vault domain of its protocol
and with the name of its asset.
Run it once after the upgrade to 1.0.0-rc.1, the service stopped: the
supervisor does not start before.

```bash
vauban-supervisor migrate-asset-secrets --dry-run
vauban-supervisor migrate-asset-secrets

# A ciphertext found on two assets is refused until its owner is named
vauban-supervisor migrate-asset-secrets --accept-shared <asset uuid>
```

See [Database migrations](docs/runbooks/db_migrations.md#upgrading-to-100-rc1)
for what each refusal asks for. The environment variables are the ones above.

> **Note**: Encrypt-on-read is also built into the application itself. When a user logs in
> with a plaintext MFA secret, it is automatically encrypted and updated in the database.
> The `migrate-secrets` subcommand is useful for bulk migration of all secrets at once.

### Migrate (schema)

Apply pending embedded database schema migrations through the baseline-aware
runner. The supervisor **never** auto-migrates at boot; DDL is an explicit
admin / package post-install step.

```bash
# Apply pending migrations
vauban-supervisor migrate
# or in development:
just run -- migrate

# Report pending migrations only (exit non-zero if any; no writes)
vauban-supervisor migrate --check

# Override the database URL (e.g. pkg post-install as the postgres OS user,
# which cannot read vauban.conf)
vauban-supervisor migrate --database-url postgresql:///vauban
```

URL resolution order: `--database-url`, then `DATABASE_URL`, then the
configured database URL from `vauban.conf` / `config/*.toml`.

### Asset Pubkeys

List SSH public keys of non-deleted assets with `auth_type = ssh_key`
(OpenSSH public key text from `connection_config`; no vault decryption).

```bash
# psql-like table (default)
vauban-supervisor asset-pubkeys
# or in development:
just run -- asset-pubkeys

# One `user@host key` line per asset (rows without a public key skipped)
vauban-supervisor asset-pubkeys --format plain
```

## API Endpoints

The `/api/v1/*` tree is the **machine-to-machine** surface. It authenticates
exclusively via **API keys** (`vbn_…` prefix, sent as `X-API-Key` or
`Authorization: Bearer vbn_…`). Human session JWTs (cookie or Bearer) are
**not** accepted on `/api/*`. Each key carries coarse scopes (`read`, `write`,
`admin`) intersected with the owner's Casbin permissions, plus an isolated
`secrets` scope (outside the read/write/admin hierarchy) dedicated to the
Vault Secrets endpoints. The `provision` scope is exclusive: its key creates,
configures and tests its own assets, and nothing else
([IAM Architecture](docs/technical/Vauban_IAM_Architecture_EN(1.2).md), §5.7).
Issuing `admin` and `provision` keys needs a permission. Keys are managed in
the web UI at `/accounts/apikeys`.

Unauthenticated endpoints (`POST /api/v1/auth/login`) exist for legacy clients
but return session JWTs usable only on **web** routes, not on subsequent
`/api/v1/*` calls. Prefer API keys for automation.

When `[api].enabled` is false, every `/api/v1/*` route returns
**501 Not Implemented** (JSON body), all methods included.

When the API is enabled, the status codes are:

| Status | Meaning |
|---|---|
| **400** | A malformed identifier (e.g. bad UUID) or a field that is not accepted. The message names the field, never the value sent. A JSON body that cannot be read is a 400, 415 or 422 |
| **401** | Missing, invalid, expired or revoked API key |
| **403** | Insufficient scope or denied authorization (including Vault Secrets provenance) |
| **404** | Nonexistent or inactive resource. For a `provision` key, also any asset that key did not create |
| **409** | The request conflicts with the current state: name already taken, asset changed meanwhile, another identity than the expected one; for a `provision` key, asset that belongs to a group |
| **429** | Too many requests. Pins and connection tests say when to retry in `Retry-After` |
| **502**, **503** | The vault or a proxy does not answer, or the target could not be reached |

These answers are honest: a denied request is a 403 and is not disguised as a
404. The `provision` scope is the exception, on purpose: it does not reveal
whether an asset out of its reach exists. Every `/api/*` response carries
`Cache-Control: no-store`.

### Authentication
- `POST /api/v1/auth/login` - Login (returns a web-session JWT; not for M2M)
- `POST /api/v1/auth/logout` - Logout

### Accounts
- `GET /api/v1/accounts` - List users
- `POST /api/v1/accounts` - Create user
- `GET /api/v1/accounts/{uuid}` - Get user
- `PUT /api/v1/accounts/{uuid}` - Update user
- `DELETE /api/v1/accounts/{uuid}` - Delete user (501 Not Implemented)

### Groups (Read-Only)
- `GET /api/v1/groups/{uuid}/members` - List group members

### Assets (User Zone -- read-only listing)
- `GET /api/v1/assets` - List assets visible to the caller
- `DELETE /api/v1/assets/{uuid}` - Delete asset (501 Not Implemented stub)

### Assets (Admin Zone -- `/api/v1/assets/manage/*`, requires `assets:manage`)
- `POST /api/v1/assets/manage` - Create asset, with an optional `credentials` block (write-only)
- `GET /api/v1/assets/manage/{uuid}` - Get asset
- `PUT /api/v1/assets/manage/{uuid}` - Update asset, rotate or clear its credentials
- `POST /api/v1/assets/manage/{uuid}/test-connection` - Test the stored destination (SSH key, SQL route, RDP certificate)
- `GET /api/v1/assets/manage/groups` - List asset groups
- `GET /api/v1/assets/manage/groups/{uuid}/assets` - List assets in a group

### SSH Host Key Verification (SSH assets, admin zone)
- `GET /api/v1/assets/manage/{uuid}/ssh-host-key` - Host key status (`verified`, `mismatch`, or `no_key`)
- `POST /api/v1/assets/manage/{uuid}/ssh-host-key` - Fetch host key from remote server (detects key changes). With `expected_new_fingerprint`, a first pin is stored only if it matches
- `POST /api/v1/assets/manage/{uuid}/ssh-host-key?confirm=true&expected_old_fingerprint=...&expected_new_fingerprint=...` - Accept a changed host key: the two fingerprints are those of the `key_changed` answer (`confirm=true` alone is a 400)

### RDP Server Certificate Pinning (RDP assets, admin zone)
- `GET /api/v1/assets/manage/{uuid}/rdp-server-cert` - Certificate status (`verified`, `mismatch`, or `no_key`)
- `POST /api/v1/assets/manage/{uuid}/rdp-server-cert` - Fetch the server TLS certificate SPKI (detects certificate changes), same use of `expected_new_fingerprint`
- `POST /api/v1/assets/manage/{uuid}/rdp-server-cert?confirm=true&expected_old_fingerprint=...&expected_new_fingerprint=...` - Accept a changed certificate, same rule

### Access Rules
- `GET /api/v1/access-rules` - List access rules
- `POST /api/v1/access-rules` - Create access rule
- `GET /api/v1/access-rules/{uuid}` - Get access rule
- `PUT /api/v1/access-rules/{uuid}` - Update access rule
- `DELETE /api/v1/access-rules/{uuid}` - Delete access rule

### Sessions
- `GET /api/v1/sessions` - List sessions
- `POST /api/v1/sessions` - Create session
- `GET /api/v1/sessions/{uuid}` - Get session
- `POST /api/v1/sessions/{uuid}/terminate` - Terminate session
- `DELETE /api/v1/sessions/{uuid}` - Delete session (501 Not Implemented)

### MCP
- `POST /api/v1/mcp/sessions` - Open an MCP session (hop 1). Requires a `vbn_` API key and `assets:connect_mcp`. Body: `asset_id`, `justification` (10–1000 characters), optional `requested_duration_seconds`, optional `replaces` (the visit this one follows: 409 when Vauban cut it). Returns `session_id`, the hop-2 `url` (`https://<bastion>/mcp`), a one-time `vbw_` bearer, `expires_at`, `mcp_protocol_versions`, the hop-2 `transport` (`direct` or `tunnel`) and, for a tunnel asset, `tunnel_spki`.

`POST /api/v1/sessions` does not open MCP visits. Hop 2 (`POST /mcp` with `Bearer vbw_…`) is on the same HTTPS origin, relayed to `vauban-proxy-mcp`. It is not this API.

### Vault Secrets (read-only, requires the dedicated `secrets` scope)
- `GET /api/v1/vault/secrets` - List authorized secrets (metadata only)
- `GET /api/v1/vault/secrets/{uuid}` - Get secret metadata (name, description, version, `updated_at`; the version counter increments on each rotation so consumers can detect one without downloading the value)
- `GET /api/v1/vault/secrets/{uuid}/value` - Get the decrypted value (critical audit event)

The whole sub-tree is GET-only by design: secrets are created, rotated, and
grouped in the web admin zone `/vault/secrets` (Casbin `vault_secrets:manage`).
Beyond the API key, every call must pass **asset provenance**: the caller's
source IP must match a registered SSH/RDP asset that actively proves its
pinned host identity, and a `(user group, secret group, asset group)` access
rule must allow the triple. See the
[Vault Architecture](docs/technical/Vauban_Vault_Architecture_EN(1.2).md)
document, Section 11.

## Testing

The project includes comprehensive tests following Rust best practices.

### Test Structure

All integration tests live under `vauban-web/tests/` and are compiled into a
**single** binary, `integration_tests`:

```
vauban-web/tests/
├── integration_tests.rs   # Entry point (mod api; mod web; mod security; …)
├── common/                # TestApp harness, router, helpers
├── fixtures/              # DB fixtures (users, assets, sessions, …)
├── api/                   # REST API tests (/api/v1/*, API keys)
├── web/                   # HTML/HTMX page and navigation-flow tests
├── security/              # Auth, CSRF, rate limiting, IDOR, MFA invariants
├── middleware/            # PermissionContext, policy drift
├── services/              # Service-layer integration (DB-only)
├── ws/                    # WebSocket endpoint tests
└── ipc/                   # vauban-access in-process IPC tests
```

`vauban-proxy-rdp` is a workspace member: `just test` covers it with the other crates.

### Setting Up Test Database

1. Run the setup script:
```bash
chmod +x vauban-web/scripts/setup_test_db.sh
./vauban-web/scripts/setup_test_db.sh
```

Or manually:
```bash
createdb vauban_test
psql -c "CREATE USER vauban_test WITH PASSWORD 'vauban_test';"
psql -c "GRANT ALL PRIVILEGES ON DATABASE vauban_test TO vauban_test;"
psql -U postgres -d vauban_test -c "GRANT ALL ON SCHEMA public TO vauban_test; ALTER SCHEMA public OWNER TO vauban_test;"
# Baseline-aware schema migrate (preferred over raw diesel migration run)
just run -- migrate --database-url postgresql://vauban_test:vauban_test@localhost/vauban_test
```

**Note**: Test configuration is in `config/testing.toml`. No environment variables needed.

2. Optional, once: make four copies of the test database (and that database itself, if it is missing), `vauban_test_1` to `vauban_test_4`, so that `just test` runs the `vauban-web` suites in four processes. The command raises `max_connections` to 500; restart PostgreSQL afterwards. Without the copies, the tests run one by one.
```bash
just create-test-databases                        # your account is a superuser
just create-test-databases sudo -u postgres psql  # otherwise
```

### Running Tests

```bash
# Full gate (workspace --all-features; one test at a time per database)
just test

# Workspace unit/lib tests only
just test --lib

# vauban-web integration binary (pin -p; --test is not workspace-wide)
cargo test -p vauban-web --test integration_tests -- --test-threads=1

# Subset by module name (examples)
cargo test -p vauban-web --test integration_tests -- web::login_post_expiry_test -- --test-threads=1
cargo test -p vauban-web --test integration_tests -- api::api_key_auth_test -- --test-threads=1

# Run tests with output
just test -- --nocapture
```

### Test Coverage

- **Unit Tests**: Services (auth, hash, JWT, TOTP), Models, Config, Error handling
- **Integration Tests**: All API handlers, Database operations
- **Security Tests**: Brute force protection, SQL injection, XSS prevention, Input validation

## License

BSD 2-Clause License. See [LICENSE](LICENSE) for details.

## Author

Richard Ben Aleya
