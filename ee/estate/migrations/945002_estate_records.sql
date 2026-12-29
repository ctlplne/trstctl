-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- What was fetched from an agreement, who stands behind it, and an export that
-- waits to be read. estate_uploads is work in hand, not projected: after a
-- restore the file is carried or collected again.
ALTER TABLE estate_shares ADD COLUMN IF NOT EXISTS agreed_by text NOT NULL DEFAULT '';
ALTER TABLE estate_shares ADD COLUMN IF NOT EXISTS key_fingerprint text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS estate_fetches (
    tenant_id uuid NOT NULL, share_id uuid NOT NULL, day date NOT NULL, digest text NOT NULL, reader text NOT NULL,
    parts jsonb NOT NULL, entries integer NOT NULL, fetches integer NOT NULL, first_at timestamptz NOT NULL,
    last_at timestamptz NOT NULL, event_sequence bigint NOT NULL,
    PRIMARY KEY (tenant_id, share_id, day, digest, reader)
);
CREATE TABLE IF NOT EXISTS estate_uploads (
    tenant_id uuid NOT NULL, installation_id uuid NOT NULL, bundle bytea, source text NOT NULL,
    state text NOT NULL CHECK (state IN ('queued', 'working', 'done', 'failed')),
    received_at timestamptz NOT NULL, data_taken_at timestamptz NOT NULL, claimed_at timestamptz,
    entries integer NOT NULL DEFAULT 0, to_record integer NOT NULL DEFAULT 0, recorded integer NOT NULL DEFAULT 0,
    added integer NOT NULL DEFAULT 0, changed integer NOT NULL DEFAULT 0, removed integer NOT NULL DEFAULT 0,
    unchanged boolean NOT NULL DEFAULT false, error text NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, installation_id)
);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['estate_fetches', 'estate_uploads'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', name || '_isolation', name);
        EXECUTE format('CREATE POLICY %I ON %I USING (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid)', name || '_isolation', name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO trstctl_app', name);
    END LOOP;
END $$;
