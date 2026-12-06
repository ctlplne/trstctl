-- C0374: a governed way to remove a chain attached to a code-signing key.
-- The row stays as a marker (so an older attach replayed later cannot bring
-- the chain back); detached_at hides it from readers.
ALTER TABLE code_signing_key_certificates
    ADD COLUMN IF NOT EXISTS detached_at timestamptz,
    ADD COLUMN IF NOT EXISTS detached_by text;
