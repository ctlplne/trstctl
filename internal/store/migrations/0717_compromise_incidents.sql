-- SPDX-License-Identifier: BUSL-1.1
-- One open incident for each act of compromise: opened by a revocation for compromise or by a
-- person, and closed by a person. Written only by projecting events. It holds identifiers of
-- what was revoked, never its content; what is still to do is computed when it is read.

-- From which event on a revocation for compromise opens an incident by itself. Revocations from
-- before the release that follows incidents open none, in a running system and in a rebuild.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS incidents_since bigint;

CREATE TABLE IF NOT EXISTS compromise_incidents (
    tenant_id      uuid        NOT NULL,
    id             text        NOT NULL CHECK (length(id) BETWEEN 1 AND 256),
    source         text        NOT NULL CHECK (source IN ('revocation', 'manual')),
    reason         text        NOT NULL CHECK (length(reason) <= 64),
    title          text        NOT NULL DEFAULT '' CHECK (length(title) <= 512),
    declared_at    timestamptz NOT NULL,
    declared_by    text        NOT NULL DEFAULT '',
    last_act_at    timestamptz NOT NULL,
    closed_at      timestamptz,
    closed_by      text        NOT NULL DEFAULT '',
    close_note     text        NOT NULL DEFAULT '' CHECK (length(close_note) <= 2000),
    left_open      jsonb       NOT NULL DEFAULT '[]'::jsonb,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE compromise_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE compromise_incidents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS compromise_incidents_isolation ON compromise_incidents;
CREATE POLICY compromise_incidents_isolation ON compromise_incidents
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
CREATE INDEX IF NOT EXISTS compromise_incidents_open_idx
    ON compromise_incidents (tenant_id, declared_at) WHERE closed_at IS NULL;
GRANT SELECT, INSERT, UPDATE, DELETE ON compromise_incidents TO trstctl_app;

-- One row for each credential that an incident covers, so that an act that takes back
-- thousands costs each of them the same.
CREATE TABLE IF NOT EXISTS compromise_incident_covers (
    tenant_id      uuid   NOT NULL,
    incident_id    text   NOT NULL,
    kind           text   NOT NULL CHECK (length(kind) BETWEEN 1 AND 64),
    ref            text   NOT NULL CHECK (length(ref) BETWEEN 1 AND 512),
    agent_id       text   NOT NULL DEFAULT '',
    event_sequence bigint NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, incident_id, kind, ref, agent_id)
);

ALTER TABLE compromise_incident_covers ENABLE ROW LEVEL SECURITY;
ALTER TABLE compromise_incident_covers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS compromise_incident_covers_isolation ON compromise_incident_covers;
CREATE POLICY compromise_incident_covers_isolation ON compromise_incident_covers
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON compromise_incident_covers TO trstctl_app;
