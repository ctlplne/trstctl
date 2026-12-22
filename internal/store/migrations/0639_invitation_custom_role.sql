-- An invitation can grant one of the tenant's own roles. The digest binds the
-- link to the permissions the role had when the administrator chose it, so a
-- later edit of the role ends the link instead of changing what it grants.
-- Built-in roles have no digest, and existing rows satisfy the new rule.
ALTER TABLE administrator_invitations
    ADD COLUMN IF NOT EXISTS role_digest bytea,
    DROP CONSTRAINT IF EXISTS administrator_invitations_role_check,
    ADD CONSTRAINT administrator_invitations_role_check
        CHECK ((role_digest IS NULL AND invited_role IN ('viewer', 'auditor', 'operator', 'ra-officer', 'admin'))
            OR (octet_length(role_digest) = 32 AND invited_role ~ '^[a-z][a-z0-9-]{1,62}$')) NOT VALID;
