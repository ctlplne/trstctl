-- The registration name is part of the original tenant registration receipt.
-- Keep subsequent organization names and guide decisions in their own projection.
CREATE TABLE tenant_setup_preferences (
    tenant_id uuid PRIMARY KEY,
    organization_name text NOT NULL DEFAULT '',
    guide_complete boolean NOT NULL DEFAULT false,
    key_backup_confirmed boolean NOT NULL DEFAULT false,
    key_backup_reminder_day smallint NOT NULL DEFAULT 0 CHECK (key_backup_reminder_day IN (0,1,3,7))
);
ALTER TABLE tenant_setup_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_setup_preferences FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_setup_preferences_isolation ON tenant_setup_preferences
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_setup_preferences TO trstctl_app;

-- Renewing an agent certificate also refreshes last_seen_at. Only the
-- heartbeat projector records the first observed heartbeat time. An older snapshot can omit it.
ALTER TABLE agents ADD COLUMN first_heartbeat_at timestamptz;
