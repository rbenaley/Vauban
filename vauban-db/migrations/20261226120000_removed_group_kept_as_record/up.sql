-- A visit cut by a group removal keeps which group it was, and an overturned
-- contestation keeps which group it gave back. Both are records of the past,
-- not links: as foreign keys they refused, for ever, to delete a group that
-- once cut a visit. The number stays (a serial is never given again); the
-- pages say when the group no longer exists.

ALTER TABLE proxy_sessions
  DROP CONSTRAINT IF EXISTS proxy_sessions_decision_source_group_id_fkey;

ALTER TABLE access_contestations
  DROP CONSTRAINT IF EXISTS access_contestations_restore_group_id_fkey;

COMMENT ON COLUMN proxy_sessions.decision_source_group_id IS
  'User group whose removal is associated with this access decision (MCP); a record: the group may have been deleted since';
COMMENT ON COLUMN access_contestations.restore_group_id IS
  'First group an overturn gave back; a record: the group may have been deleted since';
