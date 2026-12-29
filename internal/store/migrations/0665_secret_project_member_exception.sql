-- How a project member came to be a member. "tenant_admin_exception" marks a grant that a tenant
-- administrator made for a project that had no administrator of its own, with the reason given at
-- the time; an empty value is an ordinary grant. Members from before keep their grants and are
-- marked as ordinary.
ALTER TABLE secret_project_members
    ADD COLUMN IF NOT EXISTS granted_via text NOT NULL DEFAULT '' CHECK (granted_via IN ('', 'tenant_admin_exception')),
    ADD COLUMN IF NOT EXISTS grant_reason text NOT NULL DEFAULT '' CHECK (length(grant_reason) <= 500);
