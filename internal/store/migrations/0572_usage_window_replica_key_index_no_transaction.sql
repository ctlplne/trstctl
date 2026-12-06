-- migrate: no-transaction
-- C0079: build the per-replica usage-window key without blocking the usage
-- recorder. 0573 attaches it as the primary key.
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS credential_usage_windows_replica_uq
    ON credential_usage_windows (tenant_id, kind, credential_id, source, action, window_start, replica);
