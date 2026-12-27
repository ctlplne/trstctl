-- The team or person, as a record of the owners table, that answers for an assistant key.
-- The person who made the key is already recorded as its minter. Empty for every other
-- token, and for an assistant key that names no owner.
ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS owner_id text NOT NULL DEFAULT '' CHECK (length(owner_id) <= 36);
