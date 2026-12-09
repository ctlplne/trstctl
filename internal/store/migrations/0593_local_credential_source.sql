-- Preserve which event format supplied a local verifier. Existing rows have
-- exactly one representation. Refuse an ambiguous row during validation.
ALTER TABLE local_credentials
    ADD COLUMN source_schema integer NOT NULL DEFAULT 2,
    ADD COLUMN source_event_id text NOT NULL DEFAULT '';

UPDATE local_credentials SET source_schema = 1
WHERE hash <> '' AND octet_length(sealed_hash) = 0;

ALTER TABLE local_credentials ADD CONSTRAINT local_credentials_source_check CHECK (
    (source_schema = 1 AND hash <> '' AND octet_length(sealed_hash) = 0)
    OR (source_schema = 2 AND hash = '' AND octet_length(sealed_hash) > 0)
    OR (source_schema = 3 AND source_event_id <> '' AND hash = '' AND octet_length(sealed_hash) > 0)
);
