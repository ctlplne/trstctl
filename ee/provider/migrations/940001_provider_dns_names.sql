-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- The DNS names that a provider recorded for a customer, beside the names in the deployment's
-- settings file: names that the built-in issuing CA may certify ('held'), names the customer
-- asked for ('requested') and names taken away again ('withdrawn', kept so that a refused
-- renewal can say why). It is projected from provider.dns_name_* events and confined by RLS.
-- It holds no person: the history says who changed a name.
CREATE TABLE IF NOT EXISTS provider_dns_names (
    tenant_id uuid        NOT NULL,
    name      text        NOT NULL,
    state     text        NOT NULL CHECK (state IN ('held', 'requested', 'withdrawn')),
    set_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, name)
);
ALTER TABLE provider_dns_names ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_dns_names FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS provider_dns_names_isolation ON provider_dns_names;
CREATE POLICY provider_dns_names_isolation ON provider_dns_names
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON provider_dns_names TO trstctl_app;
