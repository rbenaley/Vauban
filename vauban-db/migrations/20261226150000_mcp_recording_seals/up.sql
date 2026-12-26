-- What an MCP recording held when it was sealed, kept away from the
-- recording's own folder: whoever changes the files there cannot change
-- what they are compared with.
CREATE TABLE mcp_recording_seals (
    session_uuid   UUID PRIMARY KEY REFERENCES proxy_sessions(uuid) ON DELETE CASCADE,
    journal_blake3 VARCHAR(64) NOT NULL CHECK (journal_blake3 ~ '^[0-9a-f]{64}$'),
    -- NULL: the visit has no replay file, or none that was sealed.
    replay_blake3  VARCHAR(64) CHECK (replay_blake3 ~ '^[0-9a-f]{64}$'),
    -- proxy: told by the MCP proxy as it sealed; file: read by web in the
    -- recording's folder, when the proxy's own word never came.
    sealed_by      VARCHAR(8) NOT NULL CHECK (sealed_by IN ('proxy', 'file')),
    sealed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The first time the files no longer matched. Never cleared.
    altered_at     TIMESTAMPTZ
);
COMMENT ON TABLE mcp_recording_seals IS
    'BLAKE3 digests of a sealed MCP recording, compared with its files whenever they are read';

-- Recordings already indexed: web kept the digest of their journal. None
-- was kept for their replay.
INSERT INTO mcp_recording_seals (session_uuid, journal_blake3, sealed_by)
SELECT uuid, recording_blake3, 'file'
  FROM proxy_sessions
 WHERE session_type = 'mcp'
   AND recording_blake3 ~ '^[0-9a-f]{64}$'
ON CONFLICT (session_uuid) DO NOTHING;
