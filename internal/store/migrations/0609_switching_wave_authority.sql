-- The operational CA is separate from the optional imported issuer record.
ALTER TABLE switching_waves
    ADD COLUMN authority_source text NOT NULL DEFAULT '',
    ADD COLUMN authority_id text NOT NULL DEFAULT '',
    ADD CONSTRAINT switching_wave_authority_pair CHECK (
        (authority_source = '' AND authority_id = '') OR
        (authority_source IN ('platform', 'private', 'external') AND authority_id <> '')
    );
