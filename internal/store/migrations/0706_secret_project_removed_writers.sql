-- A writer whom somebody took out of a secrets project, or whose right to write in some
-- environment somebody ended. For thirty days such a person goes on counting as a second
-- person for whoever removed them, so that nobody stands alone by removing the other.
-- Projection of secret.project.member_revoked and secret.project.member_granted.
CREATE TABLE IF NOT EXISTS secret_project_removed_writers (
    tenant_id      uuid        NOT NULL,
    project        text        NOT NULL,
    subject        text        NOT NULL CHECK (subject <> ''),
    removed_by     text        NOT NULL CHECK (removed_by <> ''),
    removed_at     timestamptz NOT NULL,
    -- The environments that the person could write before; empty means every one.
    environments   text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(environments) <= 64),
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, project, subject, removed_by)
);
ALTER TABLE secret_project_removed_writers ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_project_removed_writers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS secret_project_removed_writers_isolation ON secret_project_removed_writers;
CREATE POLICY secret_project_removed_writers_isolation ON secret_project_removed_writers
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON secret_project_removed_writers TO trstctl_app;
