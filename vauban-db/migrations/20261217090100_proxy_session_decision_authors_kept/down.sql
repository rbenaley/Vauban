ALTER TABLE proxy_sessions
  DROP CONSTRAINT IF EXISTS proxy_sessions_decision_by_id_fkey,
  ADD CONSTRAINT proxy_sessions_decision_by_id_fkey
    FOREIGN KEY (decision_by_id) REFERENCES users(id) ON DELETE SET NULL,
  DROP CONSTRAINT IF EXISTS proxy_sessions_decision_removal_by_id_fkey,
  ADD CONSTRAINT proxy_sessions_decision_removal_by_id_fkey
    FOREIGN KEY (decision_removal_by_id) REFERENCES users(id) ON DELETE SET NULL;
