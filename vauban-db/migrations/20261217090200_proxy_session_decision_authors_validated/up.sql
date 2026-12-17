-- Validate the decision author keys added NOT VALID by 20261217090100.
-- VALIDATE CONSTRAINT takes SHARE UPDATE EXCLUSIVE on proxy_sessions:
-- the scan runs while visits are still read and written. A no-op where
-- the keys were already validated.

ALTER TABLE proxy_sessions
  VALIDATE CONSTRAINT proxy_sessions_decision_by_id_fkey;

ALTER TABLE proxy_sessions
  VALIDATE CONSTRAINT proxy_sessions_decision_removal_by_id_fkey;
