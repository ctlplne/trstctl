-- migrate: no-transaction
-- Retain a fair scan order for unresolved group notices only.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_expiry_contact_idx
 ON outbox (tenant_id,expiry_contact_checked_at,id)
 WHERE expiry_contact_checked_at IS NOT NULL;
