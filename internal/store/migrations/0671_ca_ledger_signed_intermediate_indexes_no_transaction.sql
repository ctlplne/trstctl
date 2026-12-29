-- migrate: no-transaction
-- The list of what a CA signed for keys held outside trstctl, and the join that tells an
-- inventory row that it is such a certificate. A CA ledger can hold millions of serials,
-- so the indexes are built without a lock that stops issuance.
CREATE INDEX CONCURRENTLY IF NOT EXISTS ca_issued_certs_signed_intermediates_idx
    ON ca_issued_certs (tenant_id, ca_id, issued_at DESC, serial)
    WHERE issuance_event_type = 'ca.intermediate_csr.issued';

CREATE INDEX CONCURRENTLY IF NOT EXISTS ca_issued_certs_signed_intermediate_event_idx
    ON ca_issued_certs (tenant_id, issuance_event_id)
    WHERE issuance_event_type = 'ca.intermediate_csr.issued';
