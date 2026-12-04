-- SPDX-License-Identifier: BUSL-1.1

-- A Kubernetes service-account trust source can name the namespaces it serves
-- (C0066). A null or empty list keeps the older behavior: any namespace the
-- cluster signs for this issuer and audience.
ALTER TABLE workload_attester_trust_sources
    ADD COLUMN IF NOT EXISTS allowed_namespaces text[];

COMMENT ON COLUMN workload_attester_trust_sources.allowed_namespaces IS
    'Allowed Kubernetes namespaces for a k8s_sat source; empty means any namespace of the cluster.';
