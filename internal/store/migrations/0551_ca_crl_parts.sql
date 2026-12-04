-- C0182: a CRL too large for one event is published as ordered parts. Each
-- part waits here until the last one arrives; the projection then assembles
-- them, checks the SHA-256 the parts name, writes ca_crls and deletes the
-- parts. A read-model table: it is rebuilt from ca.crl.published events.
CREATE TABLE IF NOT EXISTS ca_crl_parts (
    tenant_id  uuid    NOT NULL,
    ca_id      uuid    NOT NULL,
    crl_number bigint  NOT NULL,
    der_sha256 text    NOT NULL CHECK (der_sha256 ~ '^[0-9a-f]{64}$'),
    part_index integer NOT NULL CHECK (part_index >= 1),
    part_count integer NOT NULL CHECK (part_count >= 2 AND part_index <= part_count),
    part       bytea   NOT NULL,
    PRIMARY KEY (tenant_id, ca_id, crl_number, der_sha256, part_index)
);
ALTER TABLE ca_crl_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ca_crl_parts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ca_crl_parts_isolation ON ca_crl_parts;
CREATE POLICY ca_crl_parts_isolation ON ca_crl_parts
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ca_crl_parts TO trstctl_app;
