-- migrate: no-transaction
-- A certificate page looks up the original receiver key. Both columns can
-- hold long historical keys. PostgreSQL hash indexes have a fixed-size entry
-- and recheck the original equality on the matching rows. The query also
-- checks the tenant and exact issuance lane on every lookup.
CREATE INDEX CONCURRENTLY IF NOT EXISTS identity_transitions_binding_key_idx
    ON identity_transitions USING hash (idempotency_key)
    WHERE event_type IN ('identity.issued', 'identity.renewing') AND idempotency_key <> '';

CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_ca_binding_key_idx
    ON outbox USING hash (idempotency_key)
    WHERE destination IN ('ca.issue', 'ca.renew');

-- Host CSR references bind to the exact host renewal job. Other retained
-- outbox lanes have no bearing on this lookup.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_host_binding_job_idx
    ON outbox (tenant_id, id)
    WHERE destination = 'endpoint.renew' AND required_agent_role = 'host';

-- Job bodies carry identity IDs as text. Preserve the canonical spelling
-- required by the binding reader, including for historical job payloads.
CREATE INDEX CONCURRENTLY IF NOT EXISTS identities_x509_binding_text_idx
    ON identities (tenant_id, (id::text))
    WHERE kind IN ('x509_certificate', 'x509');
