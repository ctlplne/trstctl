-- migrate: no-transaction
-- Lists the receipts that are still to be filled; empty once they are.
DROP INDEX CONCURRENTLY IF EXISTS certificate_receipt_unfilled;
CREATE INDEX CONCURRENTLY certificate_receipt_unfilled
    ON certificate_metadata_receipts (tenant_id, event_sequence)
    WHERE issuance_key_digest IS NULL;
