-- migrate: no-transaction
-- A page of the inventory asks which of its certificates an identity has in service, by the
-- names in them. Without an index that read every identity of the tenant for every page.
CREATE INDEX CONCURRENTLY IF NOT EXISTS identities_in_service_name_idx
    ON identities (tenant_id, name)
 WHERE kind = 'x509_certificate' AND status IN ('deployed', 'renewing', 'renewal_failed');
