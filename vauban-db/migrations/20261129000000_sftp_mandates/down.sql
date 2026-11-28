-- Reverse of 20261129000000_sftp_mandates. Sessions of type `sftp` are
-- removed first: the restored constraints do not admit them.
DELETE FROM proxy_sessions WHERE session_type = 'sftp';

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
                   'mcp-jsonl-v1'
               ));

ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_iacs_consistency;
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_iacs_consistency CHECK (
    (session_type = 'iacs_tunnel'
        AND industrial_protocol IS NOT NULL
        AND ews_uuid IS NOT NULL)
    OR
    (session_type IN ('ssh', 'rdp', 'mcp')
        AND industrial_protocol IS NULL
        AND ews_uuid IS NULL
        AND tunnel_target_addr IS NULL)
);

ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_sftp_mandate_chk;
DROP INDEX IF EXISTS idx_proxy_sessions_sftp_mandate;
ALTER TABLE proxy_sessions DROP COLUMN IF EXISTS sftp_mandate_id;

DROP INDEX IF EXISTS idx_sftp_mandates_live;
DROP INDEX IF EXISTS idx_sftp_mandates_user_asset;
DROP TABLE IF EXISTS sftp_mandates;
