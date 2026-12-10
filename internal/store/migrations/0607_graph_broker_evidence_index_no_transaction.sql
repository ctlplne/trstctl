-- migrate: no-transaction
-- Access-authorized graph exports reread the tenant's broker evidence on each
-- request. Ordinary certificates have no broker record to contribute.
CREATE INDEX CONCURRENTLY IF NOT EXISTS certificates_graph_broker_evidence_idx
    ON certificates (tenant_id, id) WHERE broker_issuance IS NOT NULL;
