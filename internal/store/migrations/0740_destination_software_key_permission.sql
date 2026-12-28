-- An administrator's permission to replace a key whose place the device does not tell, for one
-- destination as it was then addressed (software_key_address_sha256). Projection of
-- connector.software_key_allowed and connector.software_key_withdrawn.
ALTER TABLE deployment_targets
    ADD COLUMN IF NOT EXISTS software_key_allowed_by text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS software_key_approved_by text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS software_key_reason text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS software_key_allowed_at timestamptz,
    ADD COLUMN IF NOT EXISTS software_key_address_sha256 text NOT NULL DEFAULT '';
