-- migrate: no-transaction
-- The issuance-key and evidence lookups, built without blocking receipt writers.
-- An interrupted concurrent build can leave an invalid index under the same name.
DROP INDEX CONCURRENTLY IF EXISTS certificate_receipt_issuance_key;
CREATE INDEX CONCURRENTLY certificate_receipt_issuance_key
    ON certificate_metadata_receipts (tenant_id, issuance_key_digest)
    WHERE issuance_key_digest <> '';
DROP INDEX CONCURRENTLY IF EXISTS certificate_receipt_evidence;
CREATE INDEX CONCURRENTLY certificate_receipt_evidence
    ON certificate_metadata_receipts (tenant_id, evidence_fingerprint, event_sequence)
    WHERE evidence_fingerprint <> '';
