-- M0084 (owner decision 2026-12-05): a tenant names the CAA issuer domain its ACME server answers to.
--
-- When issuer_domain is set, every ACME order in the tenant is checked against live CAA records before it is
-- finalized, whichever challenge validated it. An empty issuer_domain, or no row, means no tenant-wide check; a
-- managed DNS zone's own CAA issuer still applies. Each change is a tenant.acme_caa_policy.set event, projected
-- here and confined by RLS.
CREATE TABLE IF NOT EXISTS tenant_acme_caa_policy (
    tenant_id     uuid        PRIMARY KEY,
    issuer_domain text        NOT NULL DEFAULT '',
    set_by        text        NOT NULL DEFAULT '',
    set_at        timestamptz NOT NULL
);
ALTER TABLE tenant_acme_caa_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_acme_caa_policy FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_acme_caa_policy_isolation ON tenant_acme_caa_policy;
CREATE POLICY tenant_acme_caa_policy_isolation ON tenant_acme_caa_policy
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_acme_caa_policy TO trstctl_app;
