-- A ceremony keeps everything its custodians decide on: the settings, the names the authority may
-- certify, its parent and the reason. A long list of names must not leave them with a digest only.
ALTER TABLE ca_key_ceremonies DROP CONSTRAINT IF EXISTS ca_key_ceremonies_reviewed_check;
ALTER TABLE ca_key_ceremonies
    ADD CONSTRAINT ca_key_ceremonies_reviewed_check CHECK (length(reviewed) <= 16384);
