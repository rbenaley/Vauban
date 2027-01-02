# Architecture Decision Records

Accepted product and architecture decisions for Vauban. Not linked
from the repository root README (architecture table stays
doc-family only).

| ADR | Title | Status |
|-----|-------|--------|
| [001](001-recording-durability-per-protocol.md) | Recording durability per protocol | Accepted (amended 2026-11-29) |
| [002](002-single-appliance-ha-posture.md) | Single-appliance scope and HA posture | Accepted |
| [003](003-local-first-recording-storage.md) | Local-first recording storage | Accepted |
| [004](004-flat-message-enum.md) | Retain flat IPC `Message` enum | Accepted |
| [005](005-capacity-envelope.md) | Single-appliance capacity envelope (estimated) | Accepted (estimated) |
| [006](006-iacs-protocol-scope.md) | IACS protocol profile scope (EIP / BACnet-SC / DNP3 / IEC 61850 MMS) | Accepted |
| [007](007-ldap-group-aggregation-phase-1.md) | LDAP User Group aggregation (Phase 1, login-only) | Accepted (amended 2026-08-22) |
| [008](008-ldaps-mapping-file-dsl.md) | LDAPS mapping file (`resolve` / `static` / `match`) | Accepted (amended 2026-08-22) |
| [009](009-mcp-no-oauth-for-now.md) | MCP hop 2 keeps the Vauban visit ticket (no MCP OAuth for now) | Accepted |
| [010](010-mcp-upstream-spki-pin.md) | MCP upstream TLS is pinned to the asset SPKI | Accepted |
| [011](011-sftp-mandate.md) | SFTP access is carried by a short-lived bearer mandate | Accepted (amended 2026-12-18) |
| [012](012-db-mandate.md) | SQL access: mandate, protocol-aware proxy, three outbound routes | Accepted (partly qualified) |
| [013](013-signed-session-tokens.md) | Session tokens are signed with a hybrid key; only `vauban-access` signs | Accepted |
| [014](014-live-session-monitoring.md) | A live view of a session is announced, passive and rebuilt on the server | Accepted (qualified on FreeBSD, 2026-12-22) |
| [015](015-mcp-identity-composite-signature.md) | The identity forwarded to an MCP server is signed with a composite key (RFC 10073) | Accepted |
| [016](016-vault-domain-per-protocol.md) | Each protocol has its own vault domain, and every secret names its asset | Accepted |
