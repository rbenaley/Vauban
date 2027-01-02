-- The digests of SSH, RDP, SFTP, SQL and industrial recordings, one row per
-- file. MCP visits keep the table of their own (mcp_recording_seals).
CREATE TABLE recording_seals (
    session_uuid UUID NOT NULL REFERENCES proxy_sessions(uuid) ON DELETE CASCADE,
    -- Relative to the folder of the recording; its meta.json is one of them.
    file         VARCHAR(128) NOT NULL,
    blake3       VARCHAR(64) NOT NULL CHECK (blake3 ~ '^[0-9a-f]{64}$'),
    -- audit: told by vauban-audit as it wrote meta.json; file: read by web in
    -- the folder, when that word never came.
    sealed_by    VARCHAR(8) NOT NULL CHECK (sealed_by IN ('audit', 'file')),
    sealed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Two seals of this recording disagreed once. Never cleared.
    disputed     BOOLEAN NOT NULL DEFAULT false,
    -- When the audit log had it that a file no longer matched. Never cleared.
    altered_at   TIMESTAMPTZ,
    PRIMARY KEY (session_uuid, file)
);
COMMENT ON TABLE recording_seals IS
    'BLAKE3 digest of each file of a recording, compared with it whenever it is read';

-- Recordings that were announced and never began: the session was never
-- connected. They were counted as waiting for ever.
UPDATE proxy_sessions
   SET is_recorded = false
 WHERE is_recorded
   AND session_type IN ('ssh', 'rdp')
   AND recording_path IS NULL
   AND connected_at IS NULL
   AND status IN ('disconnected', 'terminated', 'expired');
