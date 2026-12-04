-- C0370: the tenant consent policy in force when a Provider break-glass grant
-- was requested. Use applies the stricter of this and the policy at use time,
-- so lowering the tenant's rule while a grant is pending cannot release it.
-- Grants recorded before this column keep today's behavior (no recorded policy).
-- Projected from the break-glass request event.
ALTER TABLE provider_breakglass_grants
    ADD COLUMN IF NOT EXISTS tenant_consent_required boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS tenant_consent_approvals integer NOT NULL DEFAULT 0;
