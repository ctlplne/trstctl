-- migrate: no-transaction
-- A responder can have pending requests older than the entire inbox page.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_expiry_responder_deadline_idx
 ON outbox (tenant_id,expiry_responder_ref,expiry_due_at,id)
 WHERE destination='notification.expiry_owner' AND status='delivered' AND expiry_due_at IS NOT NULL;
