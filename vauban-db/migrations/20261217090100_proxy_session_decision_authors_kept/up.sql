-- The authors of a visit's decision (decision_by_id: who cut it;
-- decision_removal_by_id: whose group removal took its source) are kept
-- out of reviewing a contestation of it (separation of duties). With
-- ON DELETE SET NULL, hard-deleting an author erased the exclusion along
-- with the evidence of who decided. Vauban deletes users softly (a
-- tombstone keeps the row); a hard delete of a decision's author is now
-- refused while the decision is on record, like the contestations that
-- reference users.
--
-- Added NOT VALID: the table is locked only for the swap, without a scan
-- of its rows. 20261217090200 validates both in its own transaction,
-- which does not block reads or writes of proxy_sessions.

ALTER TABLE proxy_sessions
  DROP CONSTRAINT IF EXISTS proxy_sessions_decision_by_id_fkey,
  ADD CONSTRAINT proxy_sessions_decision_by_id_fkey
    FOREIGN KEY (decision_by_id) REFERENCES users(id) ON DELETE NO ACTION NOT VALID,
  DROP CONSTRAINT IF EXISTS proxy_sessions_decision_removal_by_id_fkey,
  ADD CONSTRAINT proxy_sessions_decision_removal_by_id_fkey
    FOREIGN KEY (decision_removal_by_id) REFERENCES users(id) ON DELETE NO ACTION NOT VALID;
