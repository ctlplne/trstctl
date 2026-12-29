-- SPDX-License-Identifier: BUSL-1.1
-- A managed-service provider may make one link for the first administrator of a customer that
-- never had one. Such a link lasts up to 72 hours; a link that an administrator of the
-- organization makes keeps its one hour. The issuer of a provider's link starts with
-- 'provider/', which no member reference does.
DO $$
DECLARE old_rule text;
BEGIN
    FOR old_rule IN
        SELECT conname FROM pg_constraint
         WHERE conrelid = 'administrator_invitations'::regclass AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%expires_at <= (issued_at +%'
    LOOP
        EXECUTE format('ALTER TABLE administrator_invitations DROP CONSTRAINT %I', old_rule);
    END LOOP;
END $$;
ALTER TABLE administrator_invitations
    ADD CONSTRAINT administrator_invitations_lifetime_check
        CHECK (expires_at > issued_at AND expires_at <= issued_at
            + CASE WHEN issuer_ref LIKE 'provider/%' THEN interval '72 hours' ELSE interval '1 hour' END) NOT VALID;
