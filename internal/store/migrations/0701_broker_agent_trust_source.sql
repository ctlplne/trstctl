-- SPDX-License-Identifier: BUSL-1.1
-- Two clusters can name themselves with the same issuer text, so an agent ID is bound to
-- the trust source that verified its workload. A binding from before names none and takes
-- the source of the workload's next proof.
ALTER TABLE broker_agents ADD COLUMN IF NOT EXISTS trust_source text NOT NULL DEFAULT '';
