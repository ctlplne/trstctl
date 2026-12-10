-- migrate: no-transaction
-- The graph pages host CSR references in certificate ID order. Ordinary
-- issuance keys are outside this index, so even an empty page needs no
-- scan through the tenant's other certificates.
CREATE INDEX CONCURRENTLY IF NOT EXISTS certificates_host_csr_reference_idx
    ON certificates (tenant_id, id)
    WHERE issuance_idempotency_key LIKE 'agentcsr:v2:%';
