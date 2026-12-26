-- Reverse of 20261226120000_asset_api_key_provenance. The provenance is
-- lost: after a new `up`, no provisioning key reaches its old assets.
DROP INDEX IF EXISTS idx_assets_created_by_api_key;
ALTER TABLE assets DROP COLUMN IF EXISTS created_by_api_key_uuid;
