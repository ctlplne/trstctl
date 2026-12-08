-- First-run install state and the one-time setup secrets of a fresh install.
--
-- A fresh install holds one default organization. Its first administrator
-- claims it with a one-time setup secret. Only the secret's domain-separated
-- SHA-256 is stored (never the secret). Rows are projections of the
-- install.setup_secret.issued, install.setup_secret.revoked and install.claimed
-- events and are confined by RLS.
CREATE TABLE IF NOT EXISTS install_state (
    tenant_id  uuid        PRIMARY KEY,
    state      text        NOT NULL CHECK (state IN ('unclaimed', 'claimed')),
    claimed_at timestamptz,
    claimed_by text        NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL
);
ALTER TABLE install_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE install_state FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS install_state_isolation ON install_state;
CREATE POLICY install_state_isolation ON install_state
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON install_state TO trstctl_app;

CREATE TABLE IF NOT EXISTS setup_secrets (
    tenant_id   uuid        NOT NULL,
    secret_id   uuid        NOT NULL,
    secret_hash text        NOT NULL,
    issued_at   timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    delivery    text        NOT NULL,
    status      text        NOT NULL CHECK (status IN ('active', 'superseded', 'consumed')),
    ended_at    timestamptz,
    PRIMARY KEY (tenant_id, secret_id)
);
-- At most one live secret per install.
CREATE UNIQUE INDEX IF NOT EXISTS setup_secrets_one_active ON setup_secrets (tenant_id) WHERE status = 'active';
ALTER TABLE setup_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE setup_secrets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS setup_secrets_isolation ON setup_secrets;
CREATE POLICY setup_secrets_isolation ON setup_secrets
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON setup_secrets TO trstctl_app;
