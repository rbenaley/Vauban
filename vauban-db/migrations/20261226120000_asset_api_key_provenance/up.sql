-- The API key an asset was created with. A provisioning key reaches the
-- assets that carry its UUID, and no other.
--
-- No foreign key, on purpose: revoked and expired keys are deleted by
-- the cleanup task. A reference would block that deletion, or erase
-- where the asset came from.
--
-- NULL for an asset created from the web pages, and for every asset
-- that existed before this migration: no key matches NULL.
ALTER TABLE assets ADD COLUMN created_by_api_key_uuid UUID;

CREATE INDEX idx_assets_created_by_api_key
    ON assets (created_by_api_key_uuid)
    WHERE created_by_api_key_uuid IS NOT NULL;

COMMENT ON COLUMN assets.created_by_api_key_uuid IS
    'api_keys.uuid of the key that created the asset. Not a foreign key: keys are deleted once revoked or expired. Written once, at creation.';
