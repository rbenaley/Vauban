-- NOT VALID: rows may already name a group deleted since.
ALTER TABLE access_contestations
  ADD CONSTRAINT access_contestations_restore_group_id_fkey
    FOREIGN KEY (restore_group_id) REFERENCES vauban_groups(id) NOT VALID;

ALTER TABLE proxy_sessions
  ADD CONSTRAINT proxy_sessions_decision_source_group_id_fkey
    FOREIGN KEY (decision_source_group_id) REFERENCES vauban_groups(id) NOT VALID;

COMMENT ON COLUMN access_contestations.restore_group_id IS NULL;
COMMENT ON COLUMN proxy_sessions.decision_source_group_id IS
  'User group whose removal is associated with this access decision (MCP); used to pre-select overturn restore';
