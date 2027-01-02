-- Reverse of 20261229090000_accounts_and_directory. The holds are lost:
-- the directory gives back what administrators had taken.
DROP TABLE IF EXISTS directory_account_holds;
DROP TABLE IF EXISTS directory_group_holds;
DROP INDEX IF EXISTS users_directory_id_live;
ALTER TABLE users DROP COLUMN IF EXISTS directory_id;
ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS api_keys_revoked_is_inactive;
ALTER TABLE api_keys DROP COLUMN IF EXISTS revoked_at;
