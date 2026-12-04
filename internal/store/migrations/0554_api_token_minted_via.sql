-- M0021: the credential a token was minted with. Revoking a machine session
-- then also revokes the tokens that session minted (and what those minted).
-- Empty for tokens minted by a browser session or before this column, and for
-- the session bearer itself. Projected from api_token.created events.
ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS minted_via text NOT NULL DEFAULT '';
