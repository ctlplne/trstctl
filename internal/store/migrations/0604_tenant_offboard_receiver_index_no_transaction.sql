-- migrate: no-transaction
-- Service admission must see every retained erasure receiver, including a
-- completed one. Ordinary request receipts never enter this index.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idempotency_tenant_offboard_receiver_idx
    ON idempotency_keys (tenant_id)
    WHERE key LIKE 'trstctl.internal.tenant-offboard.v1/%';
