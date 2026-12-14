-- A failed observation has no crypto asset. Preserve it independently so a
-- later failure can never turn yesterday's observations into today's proof.
CREATE TABLE cbom_tls_coverage (
    tenant_id uuid NOT NULL,
    location text NOT NULL CHECK (octet_length(location) BETWEEN 1 AND 2056),
    attempt_id text NOT NULL CHECK (attempt_id <> ''),
    event_sequence bigint NOT NULL CHECK (event_sequence > 0),
    attempted_at timestamptz NOT NULL,
    last_observed_at timestamptz,
    last_observed_sequence bigint,
    status text NOT NULL CHECK (status IN ('observed','partial','unassessed')),
    reconciled boolean NOT NULL CHECK (NOT reconciled OR status = 'observed'),
    CHECK ((last_observed_sequence IS NULL) = (last_observed_at IS NULL)),
    CHECK (last_observed_sequence IS NULL OR last_observed_sequence <= event_sequence),
    PRIMARY KEY (tenant_id, location)
);
ALTER TABLE cbom_tls_coverage ENABLE ROW LEVEL SECURITY;
ALTER TABLE cbom_tls_coverage FORCE ROW LEVEL SECURITY;
CREATE POLICY cbom_tls_coverage_isolation ON cbom_tls_coverage
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON cbom_tls_coverage TO trstctl_app;
