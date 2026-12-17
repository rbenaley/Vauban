-- Who removed the user from the group whose removal took a live MCP
-- visit's source away (stamped before the removal, on the visits that
-- lose their source). Kept apart from decision_by_id (who cut the
-- visit): when another administrator's change cuts the visit first, both
-- are authors of the decision and neither reviews a contestation of it
-- (separation of duties).

ALTER TABLE proxy_sessions
  ADD COLUMN decision_removal_by_id INTEGER REFERENCES users(id) ON DELETE SET NULL;

COMMENT ON COLUMN proxy_sessions.decision_removal_by_id IS
  'User whose group member removal took the visit''s source away; NULL when no removal did';
