-- C0513: a receipt attempt is a claim counter and cannot be negative. The
-- constraint is NOT VALID so no history is scanned under the DDL lock; every
-- new or updated row is checked. Existing tenant RLS and grants are unchanged.
ALTER TABLE agent_job_receipts DROP CONSTRAINT IF EXISTS agent_job_receipts_attempt_nonneg;
ALTER TABLE agent_job_receipts ADD CONSTRAINT agent_job_receipts_attempt_nonneg
    CHECK (attempt >= 0) NOT VALID;
