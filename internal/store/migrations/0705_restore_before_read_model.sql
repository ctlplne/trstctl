-- A full restore puts the independent rows back while the read model holds only its tenants and their secret-sync
-- commands; the last rebuild fills the rest. A row that had to find its parent before that was refused, and with it
-- the whole backup.
--
-- A secret may name an owner. Inside the restore transaction of the role that owns the table (the same window that
-- migration 0153 gives the outbox) the row is taken as the backup has it, and the rebuild that follows brings the
-- owner back. Every other write still needs an owner of the same tenant.
CREATE OR REPLACE FUNCTION secret_store_owner_tenant_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.owner_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
          FROM owners
         WHERE tenant_id = NEW.tenant_id
           AND id = NEW.owner_id
    ) AND NOT (
        coalesce(current_setting('trstctl.postgres_state_restore', true), '') = 'true'
        AND current_user = (
            SELECT pg_get_userbyid(relation.relowner)
              FROM pg_class AS relation
             WHERE relation.oid = 'secret_store'::regclass
        )
    ) THEN
        RAISE EXCEPTION 'secret_store owner does not exist in the secret tenant'
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;

-- The retry of an account rotation names its session. The schedule is queue state of its own: a reference to the
-- read model also cleared it at every rebuild. The worker that writes it has just read the session of the tenant.
ALTER TABLE pam_account_rotation_retries
    DROP CONSTRAINT IF EXISTS pam_account_rotation_retries_tenant_id_session_id_fkey;
