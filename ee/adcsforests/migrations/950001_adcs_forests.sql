-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- Migration across several Active Directory forests. Every table is projected
-- from the adcs.forest.* and adcs.program.* events and can be rebuilt.
CREATE TABLE IF NOT EXISTS adcs_forests (
    tenant_id uuid NOT NULL, forest_id uuid NOT NULL, name text NOT NULL, dns_name text NOT NULL,
    source_id uuid NOT NULL, relay_agent_id uuid NOT NULL, ca_configs text[] NOT NULL,
    created_at timestamptz NOT NULL, removed_at timestamptz,
    read_id uuid, read_requested_at timestamptz, ok_at timestamptz, failed_since timestamptz,
    last_error text NOT NULL DEFAULT '', trust_error text NOT NULL DEFAULT '', trusts_at timestamptz,
    rows_rejected integer NOT NULL DEFAULT 0, event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, forest_id)
);
CREATE TABLE IF NOT EXISTS adcs_forest_certs (
    tenant_id uuid NOT NULL, forest_id uuid NOT NULL, ca_config text NOT NULL, request_id bigint NOT NULL,
    serial text NOT NULL, template text NOT NULL, requester text NOT NULL, common_name text NOT NULL,
    not_after timestamptz NOT NULL, read_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, forest_id, ca_config, request_id)
);
CREATE INDEX IF NOT EXISTS adcs_forest_certs_serial ON adcs_forest_certs (tenant_id, serial);
CREATE TABLE IF NOT EXISTS adcs_forest_trusts (
    tenant_id uuid NOT NULL, forest_id uuid NOT NULL, partner text NOT NULL, direction text NOT NULL, kind text NOT NULL,
    PRIMARY KEY (tenant_id, forest_id, partner)
);
CREATE TABLE IF NOT EXISTS adcs_programs (
    tenant_id uuid NOT NULL, program_id uuid NOT NULL, name text NOT NULL, plan jsonb NOT NULL,
    created_by text NOT NULL, created_at timestamptz NOT NULL, removed_at timestamptz, event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, program_id)
);
CREATE TABLE IF NOT EXISTS adcs_groups (
    tenant_id uuid NOT NULL, program_id uuid NOT NULL, group_id uuid NOT NULL,
    decision text NOT NULL DEFAULT '', decided_by text NOT NULL DEFAULT '', decided_at timestamptz,
    reason text NOT NULL DEFAULT '', plan_digest text NOT NULL DEFAULT '', approved jsonb NOT NULL DEFAULT '[]'::jsonb,
    moves jsonb NOT NULL DEFAULT '[]'::jsonb, outcome text NOT NULL DEFAULT '', detail text NOT NULL DEFAULT '',
    started_by text NOT NULL DEFAULT '', started_at timestamptz, event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, program_id, group_id)
);
CREATE TABLE IF NOT EXISTS adcs_exceptions (
    tenant_id uuid NOT NULL, program_id uuid NOT NULL, forest_id uuid NOT NULL, ca_config text NOT NULL,
    serial text NOT NULL, reason text NOT NULL, accepted_by text NOT NULL, accepted_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, program_id, forest_id, ca_config, serial)
);
CREATE TABLE IF NOT EXISTS adcs_retirements (
    tenant_id uuid NOT NULL, program_id uuid NOT NULL, forest_id uuid NOT NULL, ca_config text NOT NULL,
    retired_by text NOT NULL, retired_at timestamptz NOT NULL, last_request_id bigint NOT NULL, criteria jsonb NOT NULL,
    PRIMARY KEY (tenant_id, program_id, forest_id, ca_config)
);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['adcs_forests', 'adcs_forest_certs', 'adcs_forest_trusts', 'adcs_programs',
        'adcs_groups', 'adcs_exceptions', 'adcs_retirements'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', name || '_isolation', name);
        EXECUTE format($p$CREATE POLICY %I ON %I USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
            WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)$p$, name || '_isolation', name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO trstctl_app', name);
    END LOOP;
END $$;
