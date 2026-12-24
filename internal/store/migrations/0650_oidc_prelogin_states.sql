-- A browser sign-in through an identity provider is started on one replica and
-- may finish on another. The start is kept here, in the reserved auth partition
-- of 0274, because the person's organization is not known before the sign-in.
-- Only SHA-256 digests of the secrets the browser holds are stored, so a copy
-- of a row cannot finish a sign-in. A restored installation can discard these
-- rows; the browser starts again.
CREATE TABLE oidc_prelogin_states (
    tenant_id         uuid        NOT NULL DEFAULT '00000000-0000-0000-0000-000000000002',
    id_digest         bytea       NOT NULL CHECK (octet_length(id_digest) = 32),
    state_digest      bytea       NOT NULL CHECK (octet_length(state_digest) = 32),
    nonce_digest      bytea       NOT NULL CHECK (octet_length(nonce_digest) = 32),
    verifier_digest   bytea       NOT NULL CHECK (octet_length(verifier_digest) = 32),
    user_agent_digest bytea       CHECK (user_agent_digest IS NULL OR octet_length(user_agent_digest) = 32),
    client_ip         text        NOT NULL CHECK (length(client_ip) BETWEEN 1 AND 128),
    return_to         text        NOT NULL CHECK (length(return_to) <= 2048),
    reauth            boolean     NOT NULL DEFAULT false,
    started_at        timestamptz NOT NULL,
    expires_at        timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, id_digest),
    CONSTRAINT oidc_prelogin_states_partition_chk CHECK (tenant_id = '00000000-0000-0000-0000-000000000002'::uuid),
    CONSTRAINT oidc_prelogin_states_window_chk CHECK (expires_at > started_at)
);
CREATE INDEX oidc_prelogin_states_expiry_idx ON oidc_prelogin_states (tenant_id, expires_at);
CREATE INDEX oidc_prelogin_states_source_idx ON oidc_prelogin_states (tenant_id, client_ip, expires_at);
ALTER TABLE oidc_prelogin_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_prelogin_states FORCE ROW LEVEL SECURITY;
CREATE POLICY oidc_prelogin_states_isolation ON oidc_prelogin_states
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON oidc_prelogin_states TO trstctl_app;
