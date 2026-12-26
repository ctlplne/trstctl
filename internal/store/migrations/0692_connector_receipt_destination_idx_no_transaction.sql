-- migrate: no-transaction
-- Finds what was installed last at one destination, whichever identity it belongs to.
DROP INDEX CONCURRENTLY IF EXISTS connector_delivery_receipts_destination_idx;
CREATE INDEX CONCURRENTLY connector_delivery_receipts_destination_idx
    ON connector_delivery_receipts (tenant_id, bound_target_id)
    WHERE bound_target_id IS NOT NULL;
