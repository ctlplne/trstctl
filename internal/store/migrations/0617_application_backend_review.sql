-- Keep reviewed membership independent of both deployment routing and
-- observations. A missing observation cannot remove an expected backend.
ALTER TABLE identities
    ADD COLUMN application_backend_review jsonb,
    ADD COLUMN application_backend_sequence bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT application_backend_members_present CHECK (
        (application_backend_review IS NULL AND application_backend_sequence = 0)
        OR (application_backend_sequence > 0 AND application_backend_review IS NOT NULL
            AND application_backend_review ? 'backends'
            AND jsonb_typeof(application_backend_review->'backends') = 'array'
            AND jsonb_array_length(application_backend_review->'backends') BETWEEN 1 AND 100)
    );
