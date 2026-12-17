-- The order of a mission's states (vauban-access). Two requests of one
-- visit persist their snapshots at the same time: a write only replaces a row
-- of a lower version, so an older snapshot never overwrites a newer one
-- (and a restart never reloads a step that was already done).
ALTER TABLE mcp_mandates
  ADD COLUMN version BIGINT NOT NULL DEFAULT 0;

COMMENT ON COLUMN mcp_mandates.version IS
  'Version of the stored state; a write applies only over a lower version';
