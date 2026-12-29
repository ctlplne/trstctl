-- Where the device says that the key in use of a destination lives, with when it was read.
-- Projection of connector.key_storage_read; a save of the destination clears it.
ALTER TABLE deployment_targets
    ADD COLUMN IF NOT EXISTS key_storage text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS key_storage_said text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS key_storage_why text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS key_storage_device text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS key_storage_binding text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS key_storage_object text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS key_storage_read_at timestamptz;
