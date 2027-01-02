-- Reverse of 20261230090000_cancelled_requests: a cancelled request reads
-- as expired again.
UPDATE proxy_sessions SET status = 'expired' WHERE status = 'cancelled';

ALTER TABLE proxy_sessions DROP CONSTRAINT IF EXISTS proxy_sessions_status_chk;
ALTER TABLE proxy_sessions ADD CONSTRAINT proxy_sessions_status_chk
    CHECK (status IN (
        'pending', 'approved', 'rejected', 'revoked', 'expired', 'orphaned',
        'connecting', 'active', 'suspended', 'disconnected', 'terminated', 'failed',
        'waiting_client', 'ews_connected', 'tunnel_active'
    ));
