-- The grant schema seals the verifier for the exact claim or reset event ID.
ALTER TABLE local_credentials DROP CONSTRAINT local_credentials_source_check,
    ADD CONSTRAINT local_credentials_source_check CHECK (
        (source_schema = 1 AND hash <> '' AND octet_length(sealed_hash) = 0)
        OR (source_schema = 2 AND hash = '' AND octet_length(sealed_hash) > 0)
        OR (source_schema IN (3,4,5) AND source_event_id <> '' AND hash = '' AND octet_length(sealed_hash) > 0)
    );
