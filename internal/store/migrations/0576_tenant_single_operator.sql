-- The tenant's single-operator setting.
--
-- A tenant may let its only operator approve their own requests. The switch is
-- held per tenant; each change is a tenant.single_operator.set event, projected
-- here and confined by RLS. No row means the setting was never made, which reads
-- as off.
CREATE TABLE IF NOT EXISTS tenant_single_operator (
    tenant_id uuid        PRIMARY KEY,
    enabled   boolean     NOT NULL DEFAULT false,
    set_by    text        NOT NULL DEFAULT '',
    set_at    timestamptz NOT NULL
);
ALTER TABLE tenant_single_operator ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_single_operator FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_single_operator_isolation ON tenant_single_operator;
CREATE POLICY tenant_single_operator_isolation ON tenant_single_operator
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_single_operator TO trstctl_app;
