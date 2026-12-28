-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- Keys that trstctl had made in the HSMs of BIG-IP devices, and who decided the
-- set-up of each destination. Both tables are projected from the appliance_hsm.*
-- events and can be rebuilt. Neither holds key material.
CREATE TABLE IF NOT EXISTS appliance_hsm_destinations (
    tenant_id uuid NOT NULL, target_id uuid NOT NULL, set_up_by text NOT NULL, set_up_at timestamptz NOT NULL,
    event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, target_id)
);
CREATE TABLE IF NOT EXISTS appliance_hsm_keys (
    tenant_id uuid NOT NULL, target_id uuid NOT NULL, key_object text NOT NULL,
    identity_id text NOT NULL DEFAULT '', state text NOT NULL, key_id text NOT NULL DEFAULT '',
    key_storage text NOT NULL DEFAULT '', key_partition text NOT NULL DEFAULT '', unit text NOT NULL DEFAULT '',
    cert text NOT NULL DEFAULT '', chain text NOT NULL DEFAULT '', fingerprint text NOT NULL DEFAULT '',
    previous jsonb NOT NULL DEFAULT '{}'::jsonb, made_at timestamptz, bound_at timestamptz, read_at timestamptz,
    keep_until timestamptz, removal_job text NOT NULL DEFAULT '', removed_at timestamptz, why text NOT NULL DEFAULT '',
    marked_by text NOT NULL DEFAULT '', marked_at timestamptz, event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, target_id, key_object)
);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['appliance_hsm_destinations', 'appliance_hsm_keys'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', name || '_isolation', name);
        EXECUTE format($p$CREATE POLICY %I ON %I USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
            WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)$p$, name || '_isolation', name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO trstctl_app', name);
    END LOOP;
END $$;
