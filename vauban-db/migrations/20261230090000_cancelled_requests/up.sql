-- Session status `cancelled`: a request its author took back. It was stored
-- as `expired`, which nobody could tell from a request left unanswered.
-- Kept in lock-step with `SessionStatus::ALL` and check_status_vocabulary.sh.

ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_status_chk;
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_status_chk
    CHECK (status IN (
        'pending', 'approved', 'rejected', 'revoked', 'cancelled', 'expired', 'orphaned',
        'connecting', 'active', 'suspended', 'disconnected', 'terminated', 'failed',
        'waiting_client', 'ews_connected', 'tunnel_active'
    ));
