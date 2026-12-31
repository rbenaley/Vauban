-- What MCP visits, contestations and recordings keep from this release on.
-- One migration for the whole release: it runs in one transaction, so an
-- upgrade is complete or changes nothing.

-- 1. Who made the decision that ended a visit (decision_id). A contestation
--    of that decision cannot be claimed, decided or taken over by either of
--    them (separation of duties). The two are kept apart: when another
--    administrator's change cuts the visit first, both are its authors.
--    ON DELETE NO ACTION: Vauban deletes users softly; a hard delete of an
--    author is refused while the decision is on record, or the exclusion
--    would vanish with the row.
ALTER TABLE proxy_sessions
  ADD COLUMN decision_by_id INTEGER
    CONSTRAINT proxy_sessions_decision_by_id_fkey REFERENCES users(id),
  ADD COLUMN decision_removal_by_id INTEGER
    CONSTRAINT proxy_sessions_decision_removal_by_id_fkey REFERENCES users(id);

COMMENT ON COLUMN proxy_sessions.decision_by_id IS
  'User who made the decision that ended the visit (decision_id); NULL when no human made it';
COMMENT ON COLUMN proxy_sessions.decision_removal_by_id IS
  'User whose group member removal took the visit''s source away; NULL when no removal did';

-- 2. The order of a mission's states (vauban-access). Two requests of one
--    visit persist their snapshots at the same time: a write only replaces a
--    row of a lower version, so an older snapshot never overwrites a newer
--    one (and a restart never reloads a step that was already done).
ALTER TABLE mcp_mandates
  ADD COLUMN version BIGINT NOT NULL DEFAULT 0;

COMMENT ON COLUMN mcp_mandates.version IS
  'Version of the stored state; a write applies only over a lower version';

-- 3. An overturn gives a group back only when the contested cut came from
--    that group's removal; the overturn of any other cut (a tool
--    disapproval, a termination, a rule change) is recorded with no group.
--    The group a cut took away and the group an overturn gave back are
--    records of the past, not links: as foreign keys they refused, for ever,
--    to delete such a group. The number stays (a serial is never given
--    again); the pages say when the group no longer exists.
ALTER TABLE access_contestations
  DROP CONSTRAINT IF EXISTS contestation_overturn_has_group,
  DROP CONSTRAINT IF EXISTS access_contestations_restore_group_id_fkey;

ALTER TABLE proxy_sessions
  DROP CONSTRAINT IF EXISTS proxy_sessions_decision_source_group_id_fkey;

COMMENT ON COLUMN proxy_sessions.decision_source_group_id IS
  'User group whose removal is associated with this access decision (MCP); a record: the group may have been deleted since';
COMMENT ON COLUMN access_contestations.restore_group_id IS
  'First group an overturn gave back; a record: the group may have been deleted since';

-- 4. What an MCP recording held when it was sealed, kept away from the
--    recording's own folder: whoever changes the files there cannot change
--    what they are compared with.
CREATE TABLE mcp_recording_seals (
    session_uuid   UUID PRIMARY KEY REFERENCES proxy_sessions(uuid) ON DELETE CASCADE,
    journal_blake3 VARCHAR(64) NOT NULL CHECK (journal_blake3 ~ '^[0-9a-f]{64}$'),
    -- NULL: the visit has no replay file, or none that was sealed.
    replay_blake3  VARCHAR(64) CHECK (replay_blake3 ~ '^[0-9a-f]{64}$'),
    -- proxy: told by the MCP proxy as it sealed; file: read by web in the
    -- recording's folder, when the proxy's own word never came.
    sealed_by      VARCHAR(8) NOT NULL CHECK (sealed_by IN ('proxy', 'file')),
    sealed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The first time the files no longer matched. Never cleared.
    altered_at     TIMESTAMPTZ,
    -- Kept in the write that sees two seals disagree, so that the audit log
    -- hears of it however long it was away, even when the folder says the
    -- right thing again by then.
    disputed       BOOLEAN NOT NULL DEFAULT false
);
COMMENT ON TABLE mcp_recording_seals IS
    'BLAKE3 digests of a sealed MCP recording, compared with its files whenever they are read';
COMMENT ON COLUMN mcp_recording_seals.disputed IS
  'Two seals of this recording disagreed once. Never cleared; altered_at says when the audit log had it';

-- Recordings already indexed: web kept the digest of their journal. None
-- was kept for their replay.
INSERT INTO mcp_recording_seals (session_uuid, journal_blake3, sealed_by)
SELECT uuid, recording_blake3, 'file'
  FROM proxy_sessions
 WHERE session_type = 'mcp'
   AND recording_blake3 ~ '^[0-9a-f]{64}$';

-- 5. The first comment said that NULL meant every tool. A rule that names no
--    tool grants none (shared::mcp_policy). Text only: no row changes.
COMMENT ON COLUMN access_rules.mcp_allowed_tools IS
    'MCP tools this rule names. One also in mcp_hitl_tools needs an approval, one also in mcp_require_plan_tools an approved plan. A tool is callable only when every applicable rule names it, here or in mcp_hitl_tools or mcp_require_plan_tools, and the asset catalogue approves it. NULL = none named here.';
