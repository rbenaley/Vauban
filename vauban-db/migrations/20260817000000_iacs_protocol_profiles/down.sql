-- The migration before this one (20260726000000) already allows the same types:
-- there is nothing to take back, and no asset to lose. The list used to be cut
-- here, which failed as soon as there was an asset of one of the types cut.
-- The types go with 20260726000000.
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
