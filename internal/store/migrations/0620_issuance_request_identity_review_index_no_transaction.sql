-- migrate: no-transaction
-- Signing reviews and quorum checks recover the original applicants by
-- the prepared tenant identity. Unprepared records need no index entry.
CREATE INDEX CONCURRENTLY IF NOT EXISTS issuance_requests_identity_review_idx
    ON issuance_requests (tenant_id, identity_id)
    WHERE identity_id IS NOT NULL;
