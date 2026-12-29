-- What the tenant lets a provider's staff do under their own names, for how long a token of the
-- deployment host may live, and the work sessions that were opened. All three are projected from
-- the tenant's own events.
ALTER TABLE tenant_provider_permissions ADD COLUMN IF NOT EXISTS work_roles jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE tenant_provider_permissions ADD COLUMN IF NOT EXISTS max_host_token_hours integer NOT NULL DEFAULT 0
    CHECK (max_host_token_hours BETWEEN 0 AND 8760);
ALTER TABLE tenant_provider_permissions ADD COLUMN IF NOT EXISTS work jsonb NOT NULL DEFAULT '[]'::jsonb;
