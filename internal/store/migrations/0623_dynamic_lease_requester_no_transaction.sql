-- migrate: no-transaction
-- Only the requesting operator needs these receipts after a lost reply.
-- Hash long identity names so the index remains bounded for external subjects.
CREATE INDEX CONCURRENTLY IF NOT EXISTS dynamic_lease_requester_idx
    ON dynamic_secret_leases (tenant_id, hashtextextended(requested_by, 0))
    WHERE requested_by <> '';
