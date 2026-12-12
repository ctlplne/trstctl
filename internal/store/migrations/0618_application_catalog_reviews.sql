-- Every accepted inventory is a new revision. No owner or certificate foreign
-- key may delete the evidence when an application loses its last identity.
CREATE TABLE application_catalog_reviews (
    tenant_id uuid NOT NULL,
    application_id text NOT NULL CHECK (octet_length(application_id) BETWEEN 1 AND 512),
    review_id text NOT NULL CHECK (review_id <> ''),
    previous_review_id text NOT NULL,
    reviewed_at timestamptz NOT NULL,
    reviewer text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    catalog_sha256 text NOT NULL CHECK (catalog_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    catalog jsonb NOT NULL CHECK (
        jsonb_typeof(catalog) = 'object'
        AND catalog ?& ARRAY['tenant_id','application_id','source','revision','services']
        AND catalog->>'tenant_id' = tenant_id::text
        AND catalog->>'application_id' = application_id
        AND jsonb_array_length(catalog->'services') BETWEEN 1 AND 250
    ),
    PRIMARY KEY (tenant_id, review_id),
    UNIQUE (tenant_id, application_id, sequence),
    UNIQUE (tenant_id, application_id, previous_review_id)
);
CREATE UNIQUE INDEX application_catalog_source_revision
    ON application_catalog_reviews (tenant_id, application_id, (catalog->>'source'), (catalog->>'revision'));
ALTER TABLE application_catalog_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE application_catalog_reviews FORCE ROW LEVEL SECURITY;
CREATE POLICY application_catalog_reviews_isolation ON application_catalog_reviews
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, DELETE ON application_catalog_reviews TO trstctl_app;
