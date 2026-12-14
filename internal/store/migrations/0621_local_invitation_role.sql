-- Existing links and old writers can only issue administrator grants.
-- A constant default preserves those rows without rewriting the table.
ALTER TABLE administrator_invitations
    ADD COLUMN invited_role text NOT NULL DEFAULT 'admin',
    ADD CONSTRAINT administrator_invitations_role_check
        CHECK (invited_role IN ('viewer', 'auditor', 'operator', 'ra-officer', 'admin')) NOT VALID;
