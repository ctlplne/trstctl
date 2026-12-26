-- migrate: no-transaction
-- The control plane asks every few seconds which sites have an installation whose check
-- failed. Without an index that read every delivery receipt there is.
CREATE INDEX CONCURRENTLY IF NOT EXISTS connector_delivery_receipts_unconfirmed_idx
    ON connector_delivery_receipts (tenant_id, identity_id)
 WHERE identity_id IS NOT NULL AND destination = 'connector.deploy' AND reason = 'agent_delivered_verification_failed';
