-- What an organization decided about the access keys that its people make for themselves: whether they may, and how
-- long such a key may last. It is projected from tenant.personal_keys.set events and confined by RLS. A tenant
-- without a row allows them, for at most 30 days.
CREATE TABLE IF NOT EXISTS tenant_personal_keys (
    tenant_id            uuid        PRIMARY KEY,
    enabled              boolean     NOT NULL,
    max_lifetime_seconds bigint      NOT NULL CHECK (max_lifetime_seconds > 0),
    set_by               text        NOT NULL DEFAULT '',
    set_at               timestamptz NOT NULL
);
ALTER TABLE tenant_personal_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_personal_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_personal_keys_isolation ON tenant_personal_keys;
CREATE POLICY tenant_personal_keys_isolation ON tenant_personal_keys
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_personal_keys TO trstctl_app;
