-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- One set of rules for several installations. policyfleet_records and
-- policyfleet_mentions are projected from the policyfleet.* events and can be
-- rebuilt; policyfleet_credentials cannot.

CREATE TABLE IF NOT EXISTS policyfleet_records (
    tenant_id      uuid        NOT NULL,
    kind           text        NOT NULL CHECK (kind IN ('release', 'site', 'rollout', 'center', 'exemption')),
    record_id      uuid        NOT NULL,
    record         jsonb       NOT NULL,
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    event_sequence bigint      NOT NULL,
    PRIMARY KEY (tenant_id, kind, record_id)
);

-- The names of people and the free text of a record, in the order in which the
-- record holds them.
CREATE TABLE IF NOT EXISTS policyfleet_mentions (
    tenant_id uuid    NOT NULL,
    kind      text    NOT NULL,
    record_id uuid    NOT NULL,
    position  integer NOT NULL,
    value     text    NOT NULL,
    PRIMARY KEY (tenant_id, kind, record_id, position)
);

-- The sealed access key with which a site asks its center. It is a secret, so it
-- is in no event.
CREATE TABLE IF NOT EXISTS policyfleet_credentials (
    tenant_id uuid NOT NULL, center_id uuid NOT NULL, sealed bytea NOT NULL,
    PRIMARY KEY (tenant_id, center_id)
);

ALTER TABLE policyfleet_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE policyfleet_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policyfleet_records_tenant ON policyfleet_records;
CREATE POLICY policyfleet_records_tenant ON policyfleet_records
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
ALTER TABLE policyfleet_mentions ENABLE ROW LEVEL SECURITY;
ALTER TABLE policyfleet_mentions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policyfleet_mentions_tenant ON policyfleet_mentions;
CREATE POLICY policyfleet_mentions_tenant ON policyfleet_mentions
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
ALTER TABLE policyfleet_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE policyfleet_credentials FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policyfleet_credentials_tenant ON policyfleet_credentials;
CREATE POLICY policyfleet_credentials_tenant ON policyfleet_credentials
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON policyfleet_records, policyfleet_mentions, policyfleet_credentials TO trstctl_app;
