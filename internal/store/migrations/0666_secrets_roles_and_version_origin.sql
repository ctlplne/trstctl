-- An invitation can also grant the built-in roles for people who work with secrets only:
-- secrets-developer and secrets-reader. Invitations from before keep their roles.
ALTER TABLE administrator_invitations
    DROP CONSTRAINT IF EXISTS administrator_invitations_role_check,
    ADD CONSTRAINT administrator_invitations_role_check
        CHECK ((role_digest IS NULL AND invited_role IN ('viewer', 'auditor', 'operator', 'ra-officer', 'admin', 'secrets-developer', 'secrets-reader'))
            OR (octet_length(role_digest) = 32 AND invited_role ~ '^[a-z][a-z0-9-]{1,62}$')) NOT VALID;

-- Who wrote each stored version of a secret and by what means: "person" for a write through the
-- API, "rotation" for a rotation, "recovery" for a recovery to an earlier version, and "import",
-- "promotion", "restore" or "undelete". Versions from before keep an empty origin, which the
-- history shows as not recorded.
ALTER TABLE secret_store_versions
    ADD COLUMN IF NOT EXISTS written_by text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS written_via text NOT NULL DEFAULT '' CHECK (written_via IN ('', 'person', 'rotation', 'recovery', 'import', 'promotion', 'restore', 'undelete'));
ALTER TABLE secret_store_tombstone_versions
    ADD COLUMN IF NOT EXISTS written_by text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS written_via text NOT NULL DEFAULT '' CHECK (written_via IN ('', 'person', 'rotation', 'recovery', 'import', 'promotion', 'restore', 'undelete'));
