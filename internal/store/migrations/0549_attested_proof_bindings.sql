-- C0093: a static attestation proof (an AWS or Azure instance document, a TPM
-- quote envelope) carries no freshness, so the broker and SSH attested routes
-- bind each attested workload to the first public key its proof is used with.
-- A later request for the same workload with a different key is refused. The
-- row keeps digests only: no proof bytes, no subject, no key. Operational
-- state like machine_credential_replays, outside the read model.
CREATE TABLE IF NOT EXISTS attested_proof_bindings (
    tenant_id   uuid        NOT NULL,
    route       text        NOT NULL CHECK (route IN ('broker', 'ssh')),
    proof_key   text        NOT NULL CHECK (proof_key ~ '^[0-9a-f]{64}$'),
    key_binding text        NOT NULL CHECK (key_binding ~ '^[0-9a-f]{64}$'),
    method      text        NOT NULL CHECK (method <> ''),
    bound_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, route, proof_key)
);
ALTER TABLE attested_proof_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE attested_proof_bindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS attested_proof_bindings_isolation ON attested_proof_bindings;
CREATE POLICY attested_proof_bindings_isolation ON attested_proof_bindings
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON attested_proof_bindings TO trstctl_app;
