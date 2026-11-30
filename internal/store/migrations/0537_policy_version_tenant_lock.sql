-- SPDX-License-Identifier: BUSL-1.1

-- Serialize one tenant's policy version commands without occupying the
-- deployment-wide projection lock. These rows contain no policy state.
CREATE TABLE policy_version_tenant_locks (
    tenant_id uuid PRIMARY KEY
);

ALTER TABLE policy_version_tenant_locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_version_tenant_locks FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_version_tenant_locks_isolation ON policy_version_tenant_locks
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE ON policy_version_tenant_locks TO trstctl_app;
