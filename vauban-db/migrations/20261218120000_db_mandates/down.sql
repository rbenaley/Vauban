-- Reverse of 20261218120000_db_mandates. SQL sessions and SQL assets
-- are removed first: the restored constraints do not admit them.
DELETE FROM proxy_sessions WHERE session_type IN ('mysql', 'postgres');

ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_db_recording_format_chk;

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

ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_db_request_has_no_link_chk;
ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_db_links_type_chk;
DROP INDEX IF EXISTS idx_proxy_sessions_db_transport;
DROP INDEX IF EXISTS idx_proxy_sessions_db_mandate;
ALTER TABLE proxy_sessions
    DROP COLUMN IF EXISTS db_transport_id,
    DROP COLUMN IF EXISTS db_mandate_id;

DROP INDEX IF EXISTS idx_db_transports_user_asset;
DROP INDEX IF EXISTS idx_db_transports_open;
DROP INDEX IF EXISTS idx_db_transports_mandate;
DROP TABLE IF EXISTS db_transports;

DROP INDEX IF EXISTS idx_db_mandates_live;
DROP INDEX IF EXISTS idx_db_mandates_user_asset;
DROP TABLE IF EXISTS db_mandates;

-- SQL assets go with their route: no earlier asset type can hold them.
-- Rows that reference them (rules, group links) follow by cascade.
DELETE FROM assets WHERE asset_type IN ('mysql', 'postgres');

DROP INDEX IF EXISTS idx_assets_ssh_gateway;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_db_gateway_not_self_chk;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_db_route_shape_chk;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_db_route_presence_chk;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_db_route_mode_chk;
ALTER TABLE assets
    DROP COLUMN IF EXISTS db_route_revision,
    DROP COLUMN IF EXISTS db_tls_server_name,
    DROP COLUMN IF EXISTS ssh_gateway_asset_id,
    DROP COLUMN IF EXISTS db_route_mode;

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
    'mcp'
));
