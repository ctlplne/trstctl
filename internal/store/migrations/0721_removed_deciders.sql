-- A person whose roles, or whose role's rights, somebody took. For thirty days such a
-- person goes on counting as a second person for whoever took them, so that nobody stands
-- alone by removing the others.
-- Projection of tenant.member.upserted, tenant.member.offboarded and access.role.*.
CREATE TABLE IF NOT EXISTS tenant_removed_deciders (
    tenant_id      uuid        NOT NULL,
    subject        text        NOT NULL CHECK (subject <> ''),
    removed_by     text        NOT NULL CHECK (removed_by <> ''),
    removed_at     timestamptz NOT NULL,
    -- The built-in roles taken, and the permissions taken with the tenant's own roles.
    roles          text[]      NOT NULL DEFAULT '{}',
    permissions    text[]      NOT NULL DEFAULT '{}',
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, subject, removed_by)
);
ALTER TABLE tenant_removed_deciders ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_removed_deciders FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_removed_deciders_isolation ON tenant_removed_deciders;
CREATE POLICY tenant_removed_deciders_isolation ON tenant_removed_deciders
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_removed_deciders TO trstctl_app;
