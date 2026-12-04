-- AGID pending-revocation marker (C0284). The revoke API writes one row here in
-- the SAME tenant transaction that enqueues the agentid.revoke-directive outbox
-- job, so issuance for the named subject is refused the moment the API returns,
-- before the cascade worker has written its directive row. It is a separate table
-- on purpose: agent_revocation_directives is written by the cascade with a
-- non-conflict-guarded insert and its terminal transition counts job evidence, so
-- a job-less directive row written by the API could break both.
--
-- The row is kept after the cascade commits: revoking a subject is permanent, and
-- the marker keeps the gate answer stable regardless of cascade timing.

CREATE TABLE agent_revocation_pending (
    tenant_id    uuid        NOT NULL,
    directive_id text        NOT NULL,
    subject_id   text        NOT NULL,
    reason       text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, directive_id)
);

CREATE INDEX agent_revocation_pending_subject
    ON agent_revocation_pending (tenant_id, subject_id);

ALTER TABLE agent_revocation_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_revocation_pending FORCE ROW LEVEL SECURITY;

CREATE POLICY agent_revocation_pending_isolation ON agent_revocation_pending
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_revocation_pending TO trstctl_app;
