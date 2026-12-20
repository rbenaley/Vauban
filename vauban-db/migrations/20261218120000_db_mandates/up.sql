-- SQL listener: the `mysql` and `postgres` asset types, their route,
-- mandates, transports, and the two session types with their journal
-- formats.
--
-- A SQL asset is reached by exactly one of three routes. The route is
-- held in typed columns, not in `connection_config`, so that the
-- database itself refuses a combination that is not one of the three:
--
--   direct_tls    TCP from the bastion, then verified TLS
--   ssh_tls       through an SSH gateway asset, then verified TLS
--   ssh_loopback  through an SSH gateway asset to its own loopback,
--                 without SQL TLS
--
-- There is no plain TCP route. `assets.hostname` and `assets.port`
-- always name the SQL destination: seen from the bastion on a direct
-- route, from the gateway otherwise.
--
-- Mandates and transports are written by vauban-access alone.

ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_asset_type_chk;

ALTER TABLE assets ADD CONSTRAINT assets_asset_type_chk CHECK (asset_type IN (
    'ssh',
    'rdp',
    'iacs_modbus',
    'iacs_opcua',
    'iacs_profinet',
    'iacs_iec104',
    'iacs_enip',
    'iacs_bacnet_sc',
    'iacs_dnp3',
    'iacs_iec61850',
    'iacs_tcp',
    'mcp',
    'mysql',
    'postgres'
));

ALTER TABLE assets
    ADD COLUMN db_route_mode VARCHAR(16),
    -- The SSH asset used as a gateway. No ON DELETE action: a gateway
    -- that a SQL asset still names cannot be removed alone, and a
    -- statement that removes both at once succeeds.
    ADD COLUMN ssh_gateway_asset_id INTEGER REFERENCES assets(id),
    -- Name the certificate of the engine must carry. It may differ
    -- from the address the connection is routed to.
    ADD COLUMN db_tls_server_name VARCHAR(253),
    -- Bumped, in the transaction that changes it, whenever the
    -- destination, the role, the gateway or a trust anchor changes. A
    -- mandate or a transport bound to an earlier revision opens
    -- nothing.
    ADD COLUMN db_route_revision INTEGER;

ALTER TABLE assets ADD CONSTRAINT assets_db_route_mode_chk
    CHECK (db_route_mode IS NULL
        OR db_route_mode IN ('direct_tls', 'ssh_tls', 'ssh_loopback'));

-- A SQL asset has a route, and only a SQL asset has one.
ALTER TABLE assets ADD CONSTRAINT assets_db_route_presence_chk
    CHECK ((asset_type IN ('mysql', 'postgres')) = (db_route_mode IS NOT NULL));

-- One shape per route. Presence and absence are both stated: a column
-- that a route does not use must be empty, so that a leftover value
-- can never be read as a second route.
--
-- Each branch tests `db_route_mode IS NOT NULL` first. Without it, a
-- row without a mode makes every comparison unknown, the whole
-- expression unknown, and a CHECK only refuses what is false: an SSH
-- asset could then keep a TLS name or a revision.
ALTER TABLE assets ADD CONSTRAINT assets_db_route_shape_chk CHECK (
    (db_route_mode IS NULL
        AND ssh_gateway_asset_id IS NULL
        AND db_tls_server_name IS NULL
        AND db_route_revision IS NULL)
    OR
    (db_route_mode IS NOT NULL AND db_route_mode = 'direct_tls'
        AND ssh_gateway_asset_id IS NULL
        AND db_tls_server_name IS NOT NULL
        AND db_tls_server_name <> ''
        AND db_route_revision IS NOT NULL
        AND db_route_revision >= 1)
    OR
    (db_route_mode IS NOT NULL AND db_route_mode = 'ssh_tls'
        AND ssh_gateway_asset_id IS NOT NULL
        AND db_tls_server_name IS NOT NULL
        AND db_tls_server_name <> ''
        AND db_route_revision IS NOT NULL
        AND db_route_revision >= 1)
    OR
    (db_route_mode IS NOT NULL AND db_route_mode = 'ssh_loopback'
        AND ssh_gateway_asset_id IS NOT NULL
        AND db_tls_server_name IS NULL
        -- The two literals, exactly. No name, no other address.
        AND hostname IN ('127.0.0.1', '::1')
        AND db_route_revision IS NOT NULL
        AND db_route_revision >= 1)
);

-- An asset is not its own gateway.
ALTER TABLE assets ADD CONSTRAINT assets_db_gateway_not_self_chk
    CHECK (ssh_gateway_asset_id IS NULL OR ssh_gateway_asset_id <> id);

CREATE INDEX idx_assets_ssh_gateway ON assets (ssh_gateway_asset_id)
    WHERE ssh_gateway_asset_id IS NOT NULL;

COMMENT ON COLUMN assets.db_route_mode IS
  'SQL assets only: direct_tls, ssh_tls or ssh_loopback. No plain TCP route.';
COMMENT ON COLUMN assets.ssh_gateway_asset_id IS
  'SQL assets on an SSH route: the SSH asset used as a gateway. Its type, its pinned host key and its deletion state are checked by vauban-access at each use.';
COMMENT ON COLUMN assets.db_route_revision IS
  'SQL assets only: bumped when the destination, the role, the gateway or a trust anchor changes.';

-- ---------------------------------------------------------------------------
-- Mandates
-- ---------------------------------------------------------------------------
--
-- A mandate is the bearer secret the SSH tab of a SQL client presents.
-- Only the SHA3-256 of the secret is stored. The row names the owner,
-- the asset and the engine; the client chooses none of them.

CREATE TABLE db_mandates (
    id               SERIAL PRIMARY KEY,
    uuid             UUID NOT NULL UNIQUE DEFAULT uuid_generate_v4(),
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id         INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    -- The engine: the access-rule protocol the mandate was granted for.
    protocol         VARCHAR(16) NOT NULL,
    -- Revision of the asset's route when the mandate was issued.
    route_revision   INTEGER NOT NULL,
    -- SHA3-256 of the whole secret, lowercase hexadecimal.
    secret_hash      VARCHAR(64) NOT NULL UNIQUE,
    -- Leading characters of the secret, for display only.
    secret_prefix    VARCHAR(8) NOT NULL,
    -- Address of the HTTPS peer at the TOTP step-up, canonical form.
    allowed_ip       INET NOT NULL,
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- End of the opening window: after it the secret opens no new
    -- transport. A transport already open is not closed by it.
    window_ends_at   TIMESTAMPTZ NOT NULL,
    issued_from      VARCHAR(16) NOT NULL DEFAULT 'asset_list',
    revoked_at       TIMESTAMPTZ,
    revoked_by_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    revoke_reason    VARCHAR(32),
    last_used_at     TIMESTAMPTZ,
    CONSTRAINT db_mandates_protocol_chk
        CHECK (protocol IN ('mysql', 'postgres')),
    -- No issuance from a terminal: there is none for a SQL asset.
    CONSTRAINT db_mandates_issued_from_chk
        CHECK (issued_from = 'asset_list'),
    CONSTRAINT db_mandates_secret_hash_chk
        CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT db_mandates_secret_prefix_chk
        CHECK (secret_prefix ~ '^vbd_[0-9a-f]{4}$'),
    CONSTRAINT db_mandates_route_revision_chk
        CHECK (route_revision >= 1),
    CONSTRAINT db_mandates_window_chk
        CHECK (window_ends_at > issued_at),
    -- A revocation has a date and a reason, or neither.
    CONSTRAINT db_mandates_revocation_chk
        CHECK ((revoked_at IS NULL AND revoke_reason IS NULL)
            OR (revoked_at IS NOT NULL AND revoke_reason IS NOT NULL))
);

CREATE INDEX idx_db_mandates_user_asset ON db_mandates (user_id, asset_id);
-- The mandates a transport may still be opened with.
CREATE INDEX idx_db_mandates_live ON db_mandates (window_ends_at)
    WHERE revoked_at IS NULL;

COMMENT ON TABLE db_mandates IS
  'SQL mandates: SHA3-256 of the bearer secret, owner, asset, engine, route revision, opening window. No clear secret.';

-- ---------------------------------------------------------------------------
-- Transports
-- ---------------------------------------------------------------------------
--
-- A transport is one inbound SSH connection authenticated with a
-- mandate. It outlives the opening window of its mandate and carries
-- the SQL channels. Owner, asset and engine are copied from the
-- mandate when the row is written, so that the history survives the
-- mandate and a session can be checked against its transport.

CREATE TABLE db_transports (
    id               SERIAL PRIMARY KEY,
    uuid             UUID NOT NULL UNIQUE DEFAULT uuid_generate_v4(),
    -- SET NULL: a transport row is history; it outlives its mandate.
    mandate_id       INTEGER REFERENCES db_mandates(id) ON DELETE SET NULL,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id         INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    protocol         VARCHAR(16) NOT NULL,
    route_revision   INTEGER NOT NULL,
    -- TCP peer of the SSH connection, canonical form.
    peer_ip          INET NOT NULL,
    opened_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- Fixed at opening. A channel opened later never moves it.
    deadline_at      TIMESTAMPTZ,
    closed_at        TIMESTAMPTZ,
    close_cause      VARCHAR(32),
    CONSTRAINT db_transports_protocol_chk
        CHECK (protocol IN ('mysql', 'postgres')),
    CONSTRAINT db_transports_route_revision_chk
        CHECK (route_revision >= 1),
    CONSTRAINT db_transports_deadline_chk
        CHECK (deadline_at IS NULL OR deadline_at > opened_at),
    -- A closure has a date and a cause, or neither.
    CONSTRAINT db_transports_closure_chk
        CHECK ((closed_at IS NULL AND close_cause IS NULL)
            OR (closed_at IS NOT NULL AND close_cause IS NOT NULL
                AND closed_at >= opened_at))
);

CREATE INDEX idx_db_transports_mandate ON db_transports (mandate_id)
    WHERE mandate_id IS NOT NULL;
-- The transports still open: what a revocation has to close, and what
-- the quota of a mandate counts.
CREATE INDEX idx_db_transports_open ON db_transports (mandate_id, opened_at)
    WHERE closed_at IS NULL;
CREATE INDEX idx_db_transports_user_asset ON db_transports (user_id, asset_id);

COMMENT ON TABLE db_transports IS
  'SQL transports: one inbound SSH connection authenticated with a mandate. Carries no secret.';

-- ---------------------------------------------------------------------------
-- Sessions
-- ---------------------------------------------------------------------------
--
-- A SQL connection is a session of its own type, tied to its mandate
-- and to its transport.

ALTER TABLE proxy_sessions
    ADD COLUMN db_mandate_id   INTEGER REFERENCES db_mandates(id) ON DELETE SET NULL,
    ADD COLUMN db_transport_id INTEGER REFERENCES db_transports(id) ON DELETE SET NULL;

CREATE INDEX idx_proxy_sessions_db_mandate ON proxy_sessions (db_mandate_id)
    WHERE db_mandate_id IS NOT NULL;
CREATE INDEX idx_proxy_sessions_db_transport ON proxy_sessions (db_transport_id)
    WHERE db_transport_id IS NOT NULL;

-- Only a SQL session names a mandate or a transport, and it names both
-- or neither. An access request waiting for approval names neither; a
-- SQL connection names both from its first state on. The two are told
-- apart by `credential_id = 'pending'`, not by the status alone: both
-- may expire. A row that lost its mandate or its transport to a
-- deletion keeps the other: `ON DELETE SET NULL` is history, and the
-- "both" rule is enforced when the row is written, by vauban-access.
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_db_links_type_chk
    CHECK ((db_mandate_id IS NULL AND db_transport_id IS NULL)
        OR session_type IN ('mysql', 'postgres'));

ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_db_request_has_no_link_chk
    CHECK (credential_id <> 'pending'
        OR (db_mandate_id IS NULL AND db_transport_id IS NULL));

-- `proxy_sessions_iacs_consistency` admits the session types that
-- carry no IACS column. `mysql` and `postgres` join the others.
ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_iacs_consistency;
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_iacs_consistency CHECK (
    (session_type = 'iacs_tunnel'
        AND industrial_protocol IS NOT NULL
        AND ews_uuid IS NOT NULL)
    OR
    (session_type IN ('ssh', 'rdp', 'mcp', 'sftp', 'mysql', 'postgres')
        AND industrial_protocol IS NULL
        AND ews_uuid IS NULL
        AND tunnel_target_addr IS NULL)
);

-- `mysql-jsonl-v1` and `postgres-jsonl-v1`: one JSON line per
-- statement, written by the proxy.
ALTER TABLE proxy_sessions
    DROP CONSTRAINT IF EXISTS recording_format_enum;

ALTER TABLE proxy_sessions
    ADD CONSTRAINT recording_format_enum
        CHECK (recording_format IS NULL
               OR recording_format IN (
                   'asciicast-v2',
                   'fmp4-dash',
                   'fmp4-flat',
                   'pcap-bundle',
                   'mcp-jsonl-v1',
                   'sftp-jsonl-v1',
                   'mysql-jsonl-v1',
                   'postgres-jsonl-v1'
               ));

-- The journal format of a SQL session is the one of its engine.
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_db_recording_format_chk
    CHECK (recording_format IS NULL
        OR recording_format NOT IN ('mysql-jsonl-v1', 'postgres-jsonl-v1')
        OR (session_type = 'mysql' AND recording_format = 'mysql-jsonl-v1')
        OR (session_type = 'postgres' AND recording_format = 'postgres-jsonl-v1'));
