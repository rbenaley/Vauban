-- Before decision_removal_by_id existed, a group member removal stamped
-- its author in decision_by_id on the live MCP visits it took the source
-- of, before any decision was made on them. A live visit with no decision
-- yet whose decision_by_id is set carries such a stamp, and nothing else
-- writes it: a cut always writes decision_id with decision_by_id. Move the
-- author to the column the contestation's separation of duties now reads
-- for the removal, and clear decision_by_id, which names the author of a
-- decision that does not exist yet.

UPDATE proxy_sessions
   SET decision_removal_by_id = decision_by_id,
       decision_by_id = NULL
 WHERE session_type = 'mcp'
   AND status IN ('connecting', 'active', 'suspended', 'approved')
   AND decision_id IS NULL
   AND decision_by_id IS NOT NULL
   AND decision_removal_by_id IS NULL;
