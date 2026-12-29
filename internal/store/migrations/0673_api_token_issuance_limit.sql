-- The one certificate authority and the one certificate rule that an API token may
-- issue under. Both are empty for a token without a limit, which is every token made
-- before this column. Projected from api_token.created events.
ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS limit_authority_id text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS limit_profile_name text NOT NULL DEFAULT '';
