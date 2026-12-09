-- migrate: no-transaction
-- A projection checks for another in-flight apply of this tenant's event.
-- Completed restore tokens remain as evidence but do not enter this index.
CREATE INDEX CONCURRENTLY IF NOT EXISTS restore_activity_started_event_idx
    ON trstctl_recovery.restore_activity_tokens (tenant_id, event_id)
    WHERE phase = 'started';
