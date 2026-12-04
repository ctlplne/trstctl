-- C0296: the serial a certificate was renewed from. Revoking a certificate then
-- also denies every certificate renewed from it. Empty for certificates bound
-- before this column and for first enrollments. Projected from agent.cert.renewed.
ALTER TABLE agent_certificate_bindings
    ADD COLUMN IF NOT EXISTS parent_serial text NOT NULL DEFAULT '';
