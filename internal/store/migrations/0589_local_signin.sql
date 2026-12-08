-- Local sign-in: the passphrase of the first administrator.
--
-- local_credentials is a projection of auth.local.credential.set and
-- auth.local.credential.removed. It holds the Argon2id hash exactly as the
-- event carries it (the same class of value as an API token hash), keyed by the
-- tenant-bound pseudonymous subject reference, so it holds no user name.
--
-- local_signin_attempts is EPHEMERAL runtime state, not an event projection,
-- like browser_sessions: failure counters per source network, per account and
-- per install, and the hourly summary clock. A restore may discard it; a lost
-- counter only forgives earlier failures.
--
-- install_state.claim_digest lets the claim recognise its own retry (same
-- Idempotency-Key, user name and setup code) after the install is claimed.
ALTER TABLE install_state ADD COLUMN IF NOT EXISTS claim_digest text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS local_credentials (
    tenant_id     uuid        NOT NULL,
    subject_ref   text        NOT NULL,
    hash          text        NOT NULL,
    set_at        timestamptz NOT NULL,
    change_digest text        NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, subject_ref)
);
ALTER TABLE local_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE local_credentials FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS local_credentials_isolation ON local_credentials;
CREATE POLICY local_credentials_isolation ON local_credentials
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON local_credentials TO trstctl_app;

CREATE TABLE IF NOT EXISTS local_signin_attempts (
    tenant_id         uuid        NOT NULL,
    scope             text        NOT NULL CHECK (scope IN
        ('claim_source', 'claim_global', 'login_source', 'account', 'summary_claim', 'summary_login')),
    key               text        NOT NULL,
    failures          integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
    window_started_at timestamptz NOT NULL,
    blocked_until     timestamptz,
    updated_at        timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, scope, key)
);
CREATE INDEX IF NOT EXISTS local_signin_attempts_updated_idx ON local_signin_attempts (tenant_id, updated_at);
ALTER TABLE local_signin_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE local_signin_attempts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS local_signin_attempts_isolation ON local_signin_attempts;
CREATE POLICY local_signin_attempts_isolation ON local_signin_attempts
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON local_signin_attempts TO trstctl_app;

COMMENT ON TABLE local_signin_attempts IS
    'Ephemeral, tenant-isolated local sign-in and claim failure counters shared by all control-plane replicas; not an event projection.';
