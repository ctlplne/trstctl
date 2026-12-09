-- Only the tenant's event projector changes the sign-in setting. With no
-- recorded change, an existing installation keeps its local recovery path.
CREATE TABLE tenant_local_signin_policy (
    tenant_id uuid PRIMARY KEY,
    enabled boolean NOT NULL,
    last_disabled_id text NOT NULL,
    event_sequence bigint NOT NULL CHECK (event_sequence >= 0),
    last_disabled_sequence bigint NOT NULL CHECK (last_disabled_sequence >= 0 AND last_disabled_sequence <= event_sequence),
    CHECK (enabled OR last_disabled_id <> '')
);
ALTER TABLE tenant_local_signin_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_local_signin_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_local_signin_policy_isolation ON tenant_local_signin_policy
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_local_signin_policy TO trstctl_app;
