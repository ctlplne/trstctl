-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- How the people of one customer sign in, when it was set up while the product runs: the
-- sign-in that is switched on ('live') and one that waits for its test ('draft'). Both hold a
-- reference to the client secret, never the secret. Projected from provider.sign_in_* events
-- and confined by RLS. It holds no person: the history says who changed it.
CREATE TABLE IF NOT EXISTS provider_sign_in (
    tenant_id      uuid        PRIMARY KEY,
    draft          jsonb,
    draft_version  integer     NOT NULL DEFAULT 0,
    tested_version integer     NOT NULL DEFAULT 0,
    live           jsonb,
    used           boolean     NOT NULL DEFAULT false,
    set_at         timestamptz NOT NULL
);
ALTER TABLE provider_sign_in ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_sign_in FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS provider_sign_in_isolation ON provider_sign_in;
CREATE POLICY provider_sign_in_isolation ON provider_sign_in
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON provider_sign_in TO trstctl_app;
