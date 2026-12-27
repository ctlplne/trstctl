-- Every change made in a provider's work session.
--
-- The tenant's row of provider permissions keeps the first changes of a session beside it,
-- so that the page can show them at once. This table keeps all of them, one row each,
-- projected from the tenant.provider_work.action events, so that a customer can read a long
-- session page by page, also after it ended. sequence is the position of the event.
CREATE TABLE IF NOT EXISTS tenant_provider_work_changes (
    tenant_id uuid        NOT NULL,
    work_id   text        NOT NULL,
    sequence  bigint      NOT NULL,
    at        timestamptz NOT NULL,
    action    text        NOT NULL,
    path      text        NOT NULL,
    PRIMARY KEY (tenant_id, work_id, sequence)
);
ALTER TABLE tenant_provider_work_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_provider_work_changes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_provider_work_changes_isolation ON tenant_provider_work_changes;
CREATE POLICY tenant_provider_work_changes_isolation ON tenant_provider_work_changes
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_provider_work_changes TO trstctl_app;
