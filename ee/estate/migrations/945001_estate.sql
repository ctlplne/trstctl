-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- One picture of the cryptography of several installations. Every table but
-- estate_credentials is projected from the estate.* events and can be rebuilt.
CREATE TABLE IF NOT EXISTS estate_shares (
    tenant_id uuid NOT NULL, share_id uuid NOT NULL, center text NOT NULL, reader text NOT NULL,
    data text[] NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL, ended_at timestamptz,
    PRIMARY KEY (tenant_id, share_id)
);
CREATE TABLE IF NOT EXISTS estate_installations (
    tenant_id uuid NOT NULL, installation_id uuid NOT NULL, name text NOT NULL, business_unit text NOT NULL,
    method text NOT NULL CHECK (method IN ('network', 'file')), url text NOT NULL, share_id uuid NOT NULL,
    center text NOT NULL, public_jwks text NOT NULL, data text[] NOT NULL, interval_minutes integer NOT NULL,
    ca_pem text NOT NULL, private_egress text[] NOT NULL, registered_at timestamptz NOT NULL, removed_at timestamptz,
    taken_at timestamptz, received_at timestamptz, digest text NOT NULL DEFAULT '', missing text[] NOT NULL DEFAULT '{}',
    pending_import uuid, import_sequence bigint NOT NULL DEFAULT 0,
    last_attempt_at timestamptz, last_error text NOT NULL DEFAULT '', next_collect_at timestamptz,
    PRIMARY KEY (tenant_id, installation_id)
);
-- The sealed bearer that the center presents to an installation. It is a secret, so it
-- is in no event; after a restore from events alone, the operator enters it again.
CREATE TABLE IF NOT EXISTS estate_credentials (
    tenant_id uuid NOT NULL, installation_id uuid NOT NULL, sealed bytea NOT NULL,
    PRIMARY KEY (tenant_id, installation_id)
);
CREATE TABLE IF NOT EXISTS estate_facts (
    tenant_id uuid NOT NULL, installation_id uuid NOT NULL, item_key text NOT NULL, identity text NOT NULL,
    class text NOT NULL, name text NOT NULL, algorithm text NOT NULL, key_bits integer NOT NULL, issuer text NOT NULL,
    subject text NOT NULL, not_after timestamptz, owner text NOT NULL, application text NOT NULL,
    business_unit text NOT NULL, status text NOT NULL, strength text NOT NULL, quantum_vulnerable boolean NOT NULL,
    out_of_policy boolean NOT NULL, unknown_algorithm boolean NOT NULL, migration_target text NOT NULL,
    locations text[] NOT NULL, observed_at timestamptz, evidence text NOT NULL, digest text NOT NULL,
    PRIMARY KEY (tenant_id, installation_id, item_key)
);
CREATE INDEX IF NOT EXISTS estate_facts_identity ON estate_facts (tenant_id, identity);
CREATE TABLE IF NOT EXISTS estate_facts_staging (
    LIKE estate_facts, import_id uuid NOT NULL, removed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, installation_id, import_id, item_key)
);
CREATE TABLE IF NOT EXISTS estate_history (
    tenant_id uuid NOT NULL, installation_id uuid NOT NULL, at timestamptz NOT NULL,
    items integer NOT NULL, at_risk integer NOT NULL, quantum_vulnerable integer NOT NULL, unknown_algorithm integer NOT NULL,
    PRIMARY KEY (tenant_id, installation_id, at)
);
CREATE TABLE IF NOT EXISTS estate_decisions (
    tenant_id uuid NOT NULL, identity text NOT NULL, attribute text NOT NULL, value text NOT NULL, reason text NOT NULL,
    considered text[] NOT NULL, decided_by text NOT NULL, decided_at timestamptz NOT NULL, event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, identity, attribute)
);
CREATE TABLE IF NOT EXISTS estate_viewers (
    tenant_id uuid NOT NULL, subject text NOT NULL, business_units text[] NOT NULL, event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, subject)
);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['estate_shares', 'estate_installations', 'estate_credentials', 'estate_facts',
        'estate_facts_staging', 'estate_history', 'estate_decisions', 'estate_viewers'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', name || '_isolation', name);
        EXECUTE format('CREATE POLICY %I ON %I USING (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid)', name || '_isolation', name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO trstctl_app', name);
    END LOOP;
END $$;
