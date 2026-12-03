-- SPDX-License-Identifier: BUSL-1.1

-- A cloud provider signs instance identity for every customer with the same
-- keys. This list names the accounts, projects or subscriptions one tenant
-- trust source serves. A null list on an older row is absent policy: the
-- source verifies no proof until an operator supplies one.
ALTER TABLE workload_attester_trust_sources
    ADD COLUMN IF NOT EXISTS allowed_accounts text[];

COMMENT ON COLUMN workload_attester_trust_sources.allowed_accounts IS
    'Allowed AWS account IDs (aws_iid), Google Cloud project IDs (gcp_iit) or Azure subscription IDs (azure_imds).';
