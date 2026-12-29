-- A tenant is claimed by its own people once one of them has signed in with an
-- administrative right, or has set what a provider may do. Both facts stay
-- after that person's roles or settings change.
ALTER TABLE sso_people ADD COLUMN admin_since timestamptz;
UPDATE sso_people SET admin_since = first_signed_in_at WHERE 'admin' = ANY (roles);
ALTER TABLE tenant_provider_permissions ADD COLUMN set_by_tenant boolean;
