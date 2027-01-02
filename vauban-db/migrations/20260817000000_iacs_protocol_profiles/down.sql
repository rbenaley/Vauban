-- The four profiles this migration brought do not exist before it: an asset of
-- one of them cannot stay. Its sessions, its groups and its mandates go with it
-- (ON DELETE CASCADE). Take a backup before: nothing brings them back.
DELETE FROM assets WHERE asset_type IN (
    'iacs_enip',
    'iacs_bacnet_sc',
    'iacs_dnp3',
    'iacs_iec61850'
);

ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_asset_type_chk;

-- `mcp` came with the migration before this one (20260726000000).
ALTER TABLE assets ADD CONSTRAINT assets_asset_type_chk CHECK (asset_type IN (
    'ssh',
    'rdp',
    'iacs_modbus',
    'iacs_opcua',
    'iacs_profinet',
    'iacs_iec104',
    'iacs_tcp',
    'mcp'
));
