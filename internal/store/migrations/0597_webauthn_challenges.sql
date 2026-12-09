-- Five-minute browser ceremonies are shared across replicas. A restored
-- installation can discard these rows and have the browser start again.
CREATE TABLE webauthn_challenges (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('register','login')),
    binding bytea NOT NULL CHECK (octet_length(binding) = 32),
    command_id uuid NOT NULL,
    subject_ref text NOT NULL,
    rp_id text NOT NULL CHECK (length(rp_id) BETWEEN 1 AND 253),
    origin text NOT NULL CHECK (length(origin) BETWEEN 1 AND 1024),
    user_handle bytea,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    issued_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '5 minutes'),
    spent boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, purpose, binding, command_id),
    CHECK (expires_at = issued_at + interval '5 minutes'),
    CHECK ((purpose = 'register' AND length(subject_ref) BETWEEN 1 AND 256 AND user_handle IS NOT NULL AND octet_length(user_handle) = 32)
        OR (purpose = 'login' AND subject_ref = '' AND user_handle IS NULL))
);
CREATE INDEX webauthn_challenges_expiry_idx ON webauthn_challenges(tenant_id,purpose,expires_at);
ALTER TABLE webauthn_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY webauthn_challenges_isolation ON webauthn_challenges
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON webauthn_challenges TO trstctl_app;
