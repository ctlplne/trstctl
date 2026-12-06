-- N0220 (owner decision 2026-12-05): a per-tenant key for subject references.
--
-- A subject reference (subject_ref, an erased subject's placeholder) was an unkeyed SHA-256 of the tenant ID and
-- the subject, so anyone holding a reference and a list of candidate subjects could confirm a guess. It is now an
-- HMAC under a key derived from two parts: the random salt in this table and the deployment key file, which is
-- not in the database. A database backup alone, or an event-log export alone, no longer confirms a guess.
--
-- scheme 2 is the keyed scheme and carries the salt. scheme 1 marks a tenant registered before this migration:
-- its stored references stay the unkeyed digest so its existing rows and events keep matching. A tenant with no
-- row is new and gets a scheme 2 row at its first reference.
--
-- Not tenant read-model data: the row is not projected from the event log, survives a read-model rebuild, and a
-- PostgreSQL backup carries it. Tenant offboarding deletes it, which destroys the tenant's key.
CREATE TABLE IF NOT EXISTS tenant_privacy_ref_keys (
    tenant_id  uuid        PRIMARY KEY,
    scheme     smallint    NOT NULL,
    salt       bytea       NOT NULL DEFAULT ''::bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT tenant_privacy_ref_keys_shape_chk CHECK (
        (scheme = 1 AND octet_length(salt) = 0) OR (scheme = 2 AND octet_length(salt) = 32)
    )
);

-- Tenants that exist now keep the unkeyed scheme. Done before row security is forced, so the migration role
-- needs no tenant context.
INSERT INTO tenant_privacy_ref_keys (tenant_id, scheme)
SELECT tenant_id, 1 FROM tenants
ON CONFLICT (tenant_id) DO NOTHING;

ALTER TABLE tenant_privacy_ref_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_privacy_ref_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_privacy_ref_keys_isolation ON tenant_privacy_ref_keys;
CREATE POLICY tenant_privacy_ref_keys_isolation ON tenant_privacy_ref_keys
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
-- No UPDATE: a key is created once and never changed in place.
GRANT SELECT, INSERT, DELETE ON tenant_privacy_ref_keys TO trstctl_app;
