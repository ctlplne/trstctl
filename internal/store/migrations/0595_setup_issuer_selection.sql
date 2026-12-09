-- An installed authority and an operator's choice of that authority are separate facts.
ALTER TABLE tenant_setup_preferences
    ADD COLUMN issuer_source text NOT NULL DEFAULT '',
    ADD COLUMN issuer_id text NOT NULL DEFAULT '',
    ADD CONSTRAINT setup_issuer_selection_valid CHECK (
        (issuer_source IN ('', 'deferred') AND issuer_id = '') OR
        (issuer_source IN ('private', 'external') AND issuer_id <> '')
    );
