-- A WebAuthn user handle is a random, opaque identifier scoped to one
-- relying party. Several authenticators can identify the same local account.
CREATE TABLE local_passkey_accounts (
    tenant_id uuid NOT NULL,
    rp_id text NOT NULL CHECK (length(rp_id) BETWEEN 1 AND 253),
    subject_ref text NOT NULL CHECK (subject_ref <> ''),
    user_handle bytea NOT NULL CHECK (octet_length(user_handle) = 32),
    PRIMARY KEY (tenant_id, rp_id, subject_ref),
    UNIQUE (tenant_id, rp_id, user_handle),
    FOREIGN KEY (tenant_id, subject_ref) REFERENCES local_credentials (tenant_id, subject_ref) ON DELETE CASCADE
);

-- Only the public verification record enters this table. Its authenticated
-- envelope binds it to the original registration event and the account.
CREATE TABLE local_passkeys (
    tenant_id uuid NOT NULL,
    rp_id text NOT NULL,
    subject_ref text NOT NULL,
    credential_id bytea NOT NULL CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    sealed_verifier bytea NOT NULL CHECK (octet_length(sealed_verifier) BETWEEN 1 AND 16384),
    registration_sequence bigint NOT NULL CHECK (registration_sequence > 0),
    source_event_id text NOT NULL CHECK (length(source_event_id) BETWEEN 1 AND 128),
    signature_count bigint NOT NULL CHECK (signature_count BETWEEN 0 AND 4294967295),
    registered_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, rp_id, credential_id),
    UNIQUE (tenant_id, source_event_id),
    FOREIGN KEY (tenant_id, rp_id, subject_ref) REFERENCES local_passkey_accounts (tenant_id, rp_id, subject_ref) ON DELETE CASCADE
);
CREATE INDEX local_passkeys_account_idx ON local_passkeys(tenant_id, rp_id, subject_ref);

ALTER TABLE local_passkey_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE local_passkey_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY local_passkey_accounts_isolation ON local_passkey_accounts
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON local_passkey_accounts TO trstctl_app;

ALTER TABLE local_passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE local_passkeys FORCE ROW LEVEL SECURITY;
CREATE POLICY local_passkeys_isolation ON local_passkeys
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON local_passkeys TO trstctl_app;

-- Keep the latest removal even if membership is later reactivated. An older
-- registration arriving from a catch-up worker must never restore access.
CREATE TABLE local_passkey_revocations (
    tenant_id uuid NOT NULL,
    subject_ref text NOT NULL CHECK (subject_ref <> ''),
    revoked_through bigint NOT NULL CHECK (revoked_through > 0),
    PRIMARY KEY (tenant_id, subject_ref)
);
ALTER TABLE local_passkey_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE local_passkey_revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY local_passkey_revocations_isolation ON local_passkey_revocations
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON local_passkey_revocations TO trstctl_app;
