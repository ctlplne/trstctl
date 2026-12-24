-- The settings that the custodians of a key ceremony reviewed, as JSON text, so that a request
-- that differs from them can say which setting differs. Empty for a ceremony that reviewed none.
ALTER TABLE ca_key_ceremonies
    ADD COLUMN IF NOT EXISTS reviewed text NOT NULL DEFAULT '' CHECK (length(reviewed) <= 4096);
