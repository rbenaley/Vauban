-- SFTP listener: mandates, the `sftp` session type and its journal format.
--
-- A mandate is the bearer secret an SFTP client presents to the sshd of
-- vauban-proxy-ssh. Only the SHA3-256 of the secret is stored. The row
-- names the owner and the target; the client chooses neither.
--
-- Written by vauban-access (issue, resolve, revoke). Read by vauban-web
-- for the mandate lists.

CREATE TABLE sftp_mandates (
    id               SERIAL PRIMARY KEY,
    uuid             UUID NOT NULL UNIQUE DEFAULT uuid_generate_v4(),
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id         INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    -- SHA3-256 of the whole secret, lowercase hexadecimal.
    secret_hash      VARCHAR(64) NOT NULL UNIQUE,
    -- Leading characters of the secret, for display only.
    secret_prefix    VARCHAR(8) NOT NULL,
    -- Address of the HTTPS peer at the TOTP step-up, canonical form.
    allowed_ip       INET NOT NULL,
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- End of the opening window: after it the secret opens no connection.
    window_ends_at   TIMESTAMPTZ NOT NULL,
    issued_from      VARCHAR(16) NOT NULL,
    -- SSH session the mandate was issued from, when there is one.
    parent_session_id UUID,
    revoked_at       TIMESTAMPTZ,
    revoked_by_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    revoke_reason    VARCHAR(32),
    last_used_at     TIMESTAMPTZ,
    CONSTRAINT sftp_mandates_issued_from_chk
        CHECK (issued_from IN ('terminal', 'asset_list')),
    CONSTRAINT sftp_mandates_secret_hash_chk
        CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT sftp_mandates_window_chk
        CHECK (window_ends_at > issued_at),
    -- A revocation has a date and a reason, or neither.
    CONSTRAINT sftp_mandates_revocation_chk
        CHECK ((revoked_at IS NULL AND revoke_reason IS NULL)
            OR (revoked_at IS NOT NULL AND revoke_reason IS NOT NULL))
);

CREATE INDEX idx_sftp_mandates_user_asset ON sftp_mandates (user_id, asset_id);
-- The mandates a connection may still be opened with.
CREATE INDEX idx_sftp_mandates_live ON sftp_mandates (window_ends_at)
    WHERE revoked_at IS NULL;

COMMENT ON TABLE sftp_mandates IS
  'SFTP mandates: SHA3-256 of the bearer secret, owner, target, opening window. No clear secret.';

-- An SFTP connection is a session of its own type, tied to its mandate.
ALTER TABLE proxy_sessions
    ADD COLUMN sftp_mandate_id INTEGER REFERENCES sftp_mandates(id) ON DELETE SET NULL;

CREATE INDEX idx_proxy_sessions_sftp_mandate ON proxy_sessions (sftp_mandate_id)
    WHERE sftp_mandate_id IS NOT NULL;

-- Only an `sftp` session may name a mandate.
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_sftp_mandate_chk
    CHECK (sftp_mandate_id IS NULL OR session_type = 'sftp');

-- `proxy_sessions_iacs_consistency` admits the session types that carry
-- no IACS column. `sftp` joins `ssh`, `rdp` and `mcp`.
ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_iacs_consistency;
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_iacs_consistency CHECK (
    (session_type = 'iacs_tunnel'
        AND industrial_protocol IS NOT NULL
        AND ews_uuid IS NOT NULL)
    OR
    (session_type IN ('ssh', 'rdp', 'mcp', 'sftp')
        AND industrial_protocol IS NULL
        AND ews_uuid IS NULL
        AND tunnel_target_addr IS NULL)
);

-- `sftp-jsonl-v1`: one JSON line per SFTP request, written by the proxy.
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
                   'sftp-jsonl-v1'
               ));
