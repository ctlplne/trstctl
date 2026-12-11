-- A discovery finding follows its latest sighting. Preserve the membership
-- of each CA account read so later sightings cannot rewrite a comparison.
CREATE TABLE ca_account_order_observations (
    tenant_id uuid NOT NULL,
    run_id uuid NOT NULL,
    order_id bigint NOT NULL CHECK (order_id > 0),
    certificate_id bigint NOT NULL CHECK (certificate_id > 0),
    finding_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, run_id, order_id, certificate_id, finding_id),
    FOREIGN KEY (tenant_id, run_id) REFERENCES discovery_runs (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, finding_id) REFERENCES discovery_findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ca_account_order_by_finding ON ca_account_order_observations (tenant_id, finding_id);
ALTER TABLE ca_account_order_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ca_account_order_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY ca_account_order_observations_isolation ON ca_account_order_observations
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON ca_account_order_observations TO trstctl_app;
