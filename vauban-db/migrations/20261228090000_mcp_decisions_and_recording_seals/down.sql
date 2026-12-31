-- Rolling back must never lose who cut a visit, nor who removed a user from
-- the group whose removal took its source: those authors are kept out of
-- reviewing a contestation of the decision (separation of duties), and
-- dropping the columns would let them review it. Refused while any row
-- carries one: resolve those decisions first. Nothing is changed then.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM proxy_sessions WHERE decision_by_id IS NOT NULL) THEN
    RAISE EXCEPTION 'proxy_sessions holds decisions whose author is kept in decision_by_id; this rollback would lose it and the separation of duties it enforces. Refused.';
  END IF;
  IF EXISTS (SELECT 1 FROM proxy_sessions WHERE decision_removal_by_id IS NOT NULL) THEN
    RAISE EXCEPTION 'proxy_sessions holds decisions whose group removal author is kept in decision_removal_by_id; this rollback would lose it and the separation of duties it enforces. Refused.';
  END IF;
END
$$;

COMMENT ON COLUMN access_rules.mcp_allowed_tools IS
    'MCP tools granted by this rule. NULL = unrestricted (asset catalog); empty = deny-all; else allow-list. Intersected across applicable rules at session open.';

DROP TABLE mcp_recording_seals;

-- NOT VALID: rows may already name a group deleted since, or an overturn
-- that gave no group back.
ALTER TABLE access_contestations
  ADD CONSTRAINT access_contestations_restore_group_id_fkey
    FOREIGN KEY (restore_group_id) REFERENCES vauban_groups(id) NOT VALID,
  ADD CONSTRAINT contestation_overturn_has_group
    CHECK (status <> 'overturned' OR restore_group_id IS NOT NULL) NOT VALID;

ALTER TABLE proxy_sessions
  ADD CONSTRAINT proxy_sessions_decision_source_group_id_fkey
    FOREIGN KEY (decision_source_group_id) REFERENCES vauban_groups(id) NOT VALID;

COMMENT ON COLUMN access_contestations.restore_group_id IS NULL;
COMMENT ON COLUMN proxy_sessions.decision_source_group_id IS
  'User group whose removal is associated with this access decision (MCP); used to pre-select overturn restore';

ALTER TABLE mcp_mandates
  DROP COLUMN version;

ALTER TABLE proxy_sessions
  DROP COLUMN decision_removal_by_id,
  DROP COLUMN decision_by_id;
