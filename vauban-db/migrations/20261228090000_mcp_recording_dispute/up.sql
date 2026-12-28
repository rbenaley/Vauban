-- Two seals of an MCP recording disagreed: kept in the write that sees it, so
-- that the audit log hears of it however long it was away, even when the
-- folder says the right thing again by then.
ALTER TABLE mcp_recording_seals
  ADD COLUMN disputed BOOLEAN NOT NULL DEFAULT false;
COMMENT ON COLUMN mcp_recording_seals.disputed IS
  'Two seals of this recording disagreed once. Never cleared; altered_at says when the audit log had it';
