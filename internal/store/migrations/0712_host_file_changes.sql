-- SPDX-License-Identifier: BUSL-1.1
-- Files that an agent installed on its host and that are no longer what the agent left there.
-- A row opens when an agent first reports the difference and closes when its report no longer
-- holds it. Written only by projecting agent.managed_files.observed and
-- agent.managed_file.released. No content of a file is ever held.

CREATE TABLE IF NOT EXISTS host_file_changes (
    tenant_id      uuid        NOT NULL,
    id             uuid        NOT NULL,
    agent_id       uuid        NOT NULL,
    agent_name     text        NOT NULL CHECK (length(agent_name) <= 512),
    target_id      text        NOT NULL CHECK (length(target_id) <= 64),
    connector      text        NOT NULL CHECK (length(connector) <= 64),
    path           text        NOT NULL CHECK (length(path) BETWEEN 1 AND 1024),
    fingerprint    text        NOT NULL CHECK (length(fingerprint) <= 128),
    private_key    boolean     NOT NULL,
    differences    text[]      NOT NULL,
    mode           integer     NOT NULL DEFAULT 0,
    want_mode      integer     NOT NULL DEFAULT 0,
    can_restore    boolean     NOT NULL,
    delivered_at   timestamptz NOT NULL,
    detected_at    timestamptz NOT NULL,
    resolved_at    timestamptz,
    released_at    timestamptz,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE host_file_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE host_file_changes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS host_file_changes_isolation ON host_file_changes;
CREATE POLICY host_file_changes_isolation ON host_file_changes
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
CREATE INDEX IF NOT EXISTS host_file_changes_open_idx
    ON host_file_changes (tenant_id, agent_id) WHERE resolved_at IS NULL;
GRANT SELECT, INSERT, UPDATE, DELETE ON host_file_changes TO trstctl_app;
