-- SPDX-License-Identifier: BUSL-1.1

-- A full restore leaves one notice per organization: the deployment was put
-- back to the moment of a backup, and whatever changed after that moment is
-- undone. The notice stays on screen for administrators until one of them
-- confirms that they have checked. It belongs to this deployment, not to the
-- backup, so a restore never imports it.
CREATE TABLE IF NOT EXISTS trstctl_recovery.restore_notices (
    tenant_id UUID NOT NULL,
    operation_id UUID NOT NULL,
    cut_at TIMESTAMPTZ NOT NULL,
    restored_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    logged_at TIMESTAMPTZ,
    acknowledged_at TIMESTAMPTZ,
    acknowledged_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, operation_id),
    CONSTRAINT restore_notices_acknowledged_chk CHECK
        ((acknowledged_at IS NULL AND acknowledged_by = '') OR (acknowledged_at IS NOT NULL AND acknowledged_by <> ''))
);
ALTER TABLE trstctl_recovery.restore_notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE trstctl_recovery.restore_notices FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS restore_notices_tenant_isolation ON trstctl_recovery.restore_notices;
CREATE POLICY restore_notices_tenant_isolation
    ON trstctl_recovery.restore_notices
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, UPDATE (acknowledged_at, acknowledged_by) ON trstctl_recovery.restore_notices TO trstctl_app;
