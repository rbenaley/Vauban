-- Rolling back must never lose who removed a user from the group whose
-- removal took a visit's source away: that author is kept out of
-- reviewing a contestation of the decision (separation of duties), and
-- dropping the column would let them review it. Refused while any row
-- carries one: resolve those decisions first.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM proxy_sessions WHERE decision_removal_by_id IS NOT NULL) THEN
    RAISE EXCEPTION 'proxy_sessions holds decisions whose group removal author is kept in decision_removal_by_id; this rollback would lose it and the separation of duties it enforces. Refused.';
  END IF;
END
$$;

ALTER TABLE proxy_sessions
  DROP COLUMN IF EXISTS decision_removal_by_id;
