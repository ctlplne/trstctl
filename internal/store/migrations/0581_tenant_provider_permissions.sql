-- The tenant's provider permissions.
--
-- A tenant decides what a managed-service provider may do to it, one class of
-- action at a time. The setting is held per tenant; each change is a
-- tenant.provider_permissions.set event, projected here and confined by RLS.
-- A class with no value here takes its default, which depends on whether the
-- tenant has any member yet.
CREATE TABLE IF NOT EXISTS tenant_provider_permissions (
    tenant_id  uuid        PRIMARY KEY,
    operations jsonb       NOT NULL DEFAULT '{}',
    set_by     text        NOT NULL DEFAULT '',
    set_at     timestamptz NOT NULL
);
ALTER TABLE tenant_provider_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_provider_permissions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_provider_permissions_isolation ON tenant_provider_permissions;
CREATE POLICY tenant_provider_permissions_isolation ON tenant_provider_permissions
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_provider_permissions TO trstctl_app;
