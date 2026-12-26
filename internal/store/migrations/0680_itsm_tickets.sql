-- The tickets trstctl has in ServiceNow and Jira: which system, the record's own ID and
-- number as that system answered them, its state as last read, and the certificate,
-- incident or notice case it is about. Projection of itsm.ticket.recorded.
CREATE TABLE IF NOT EXISTS itsm_tickets (
    tenant_id      uuid        NOT NULL,
    id             text        NOT NULL,
    system         text        NOT NULL CHECK (system IN ('servicenow', 'jira')),
    channel_id     text        NOT NULL DEFAULT '',
    case_key       text        NOT NULL DEFAULT '',
    generation     integer     NOT NULL DEFAULT 1,
    status         text        NOT NULL CHECK (status IN ('opening', 'open', 'closing', 'closed', 'failed')),
    case_ended     boolean     NOT NULL DEFAULT false,
    certificate_id text        NOT NULL DEFAULT '',
    incident_id    text        NOT NULL DEFAULT '',
    summary        text        NOT NULL DEFAULT '',
    severity       text        NOT NULL DEFAULT '',
    mark           bigint      NOT NULL DEFAULT 0,
    alert_ref      text        NOT NULL DEFAULT '',
    external_id    text        NOT NULL DEFAULT '',
    number         text        NOT NULL DEFAULT '',
    state          text        NOT NULL DEFAULT '',
    reason         text        NOT NULL DEFAULT '',
    opened_at      timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    event_sequence bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS itsm_tickets_case_idx ON itsm_tickets (tenant_id, channel_id, case_key, generation DESC);
CREATE INDEX IF NOT EXISTS itsm_tickets_certificate_idx ON itsm_tickets (tenant_id, certificate_id, opened_at DESC);
CREATE INDEX IF NOT EXISTS itsm_tickets_incident_idx ON itsm_tickets (tenant_id, incident_id, opened_at DESC);
ALTER TABLE itsm_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE itsm_tickets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS itsm_tickets_isolation ON itsm_tickets;
CREATE POLICY itsm_tickets_isolation ON itsm_tickets
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON itsm_tickets TO trstctl_app;
