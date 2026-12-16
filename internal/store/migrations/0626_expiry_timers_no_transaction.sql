-- migrate: no-transaction
-- Expiry notices are a small fraction of outbox work.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_expiry_timer_idx
  ON outbox (expiry_due_at, tenant_id, id)
  WHERE expiry_due_at IS NOT NULL;
