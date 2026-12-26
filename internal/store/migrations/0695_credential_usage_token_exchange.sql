-- A job that exchanges a platform token is recorded as a use of kind
-- token_exchange (its credential id is the SPIFFE ID it was given), so that the
-- inventory can list it and say when it last did. Existing rows hold the kinds
-- the checks already admit.

ALTER TABLE credential_usage
    DROP CONSTRAINT IF EXISTS credential_usage_kind_check;

ALTER TABLE credential_usage
    ADD CONSTRAINT credential_usage_kind_check
        CHECK (kind IN ('api_token', 'machine_auth', 'browser_session', 'token_exchange')) NOT VALID;

ALTER TABLE credential_usage
    VALIDATE CONSTRAINT credential_usage_kind_check;

ALTER TABLE credential_usage_sources
    DROP CONSTRAINT IF EXISTS credential_usage_sources_kind_check;

ALTER TABLE credential_usage_sources
    ADD CONSTRAINT credential_usage_sources_kind_check
        CHECK (kind IN ('api_token', 'machine_auth', 'browser_session', 'token_exchange')) NOT VALID;

ALTER TABLE credential_usage_sources
    VALIDATE CONSTRAINT credential_usage_sources_kind_check;
