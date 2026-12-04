-- SPDX-License-Identifier: BUSL-1.1

-- M0037: how old an aws_iid or azure_imds attestation document may be, in
-- seconds, per trust source. Zero keeps the older behavior of no age limit.
ALTER TABLE workload_attester_trust_sources
    ADD COLUMN IF NOT EXISTS max_age_seconds integer NOT NULL DEFAULT 0;

COMMENT ON COLUMN workload_attester_trust_sources.max_age_seconds IS
    'Maximum document age in seconds for an aws_iid or azure_imds source; 0 means no age limit.';
