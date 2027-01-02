-- Accounts, API keys and directory users.

-- When a key was revoked. It stays listed 90 days after that, then the
-- cleanup deletes it. A key already inactive counts from now: nobody
-- wrote down when it was revoked.
ALTER TABLE api_keys ADD COLUMN revoked_at TIMESTAMPTZ;
UPDATE api_keys SET revoked_at = now() WHERE NOT is_active;
ALTER TABLE api_keys ADD CONSTRAINT api_keys_revoked_is_inactive
    CHECK (revoked_at IS NULL OR NOT is_active);

-- The identifier the directory never changes (objectGUID, entryUUID),
-- as vauban-auth reads it. NULL for a local account, and for a directory
-- account until its next login.
ALTER TABLE users ADD COLUMN directory_id VARCHAR(64);
CREATE UNIQUE INDEX users_directory_id_live
    ON users (directory_id)
    WHERE directory_id IS NOT NULL AND NOT is_deleted;

-- What an administrator took from a directory user. The directory gives
-- nothing of it back until an administrator allows it again.
CREATE TABLE directory_group_holds (
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES vauban_groups (id) ON DELETE CASCADE,
    held_by VARCHAR(150) NOT NULL,
    held_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, group_id)
);

-- Deleted directory accounts: no login creates them again. The names are
-- in lower case: the one of the account, the one it logged in with.
CREATE TABLE directory_account_holds (
    uuid UUID PRIMARY KEY,
    username VARCHAR(150) NOT NULL,
    login_name VARCHAR(255) NOT NULL,
    directory_id VARCHAR(64),
    held_by VARCHAR(150) NOT NULL,
    held_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX directory_account_holds_username ON directory_account_holds (username);
CREATE INDEX directory_account_holds_login ON directory_account_holds (login_name);
CREATE INDEX directory_account_holds_directory ON directory_account_holds (directory_id)
    WHERE directory_id IS NOT NULL;
