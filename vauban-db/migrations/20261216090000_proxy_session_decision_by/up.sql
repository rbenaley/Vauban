-- Who made the decision that ended a visit (decision_id): the human who
-- terminated it, revoked the grant, changed the rule or disapproved the
-- tool. NULL for a decision no human made (automatic checks, expiry) and
-- for decisions recorded before this column. A contestation of that
-- decision cannot be claimed, decided or taken over by this user
-- (separation of duties).

ALTER TABLE proxy_sessions
  ADD COLUMN decision_by_id INTEGER REFERENCES users(id) ON DELETE SET NULL;

COMMENT ON COLUMN proxy_sessions.decision_by_id IS
  'User who made the decision that ended the visit (decision_id); NULL when no human made it';
