-- A k8s_sat trust source may name the service accounts it serves, as
-- namespace/name, besides its namespaces. NULL accepts every account.
ALTER TABLE workload_attester_trust_sources
    ADD COLUMN IF NOT EXISTS allowed_service_accounts text[];
