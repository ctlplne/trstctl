-- A customer erasure that the read model could not apply waits here, so that
-- the events of every other customer go on. The erasure itself removes the row.
CREATE TABLE projection_held_erasures (
    tenant_id       uuid        PRIMARY KEY,
    event_id        text        NOT NULL,
    event_sequence  bigint      NOT NULL CHECK (event_sequence > 0),
    step            text        NOT NULL,
    attempts        integer     NOT NULL DEFAULT 1,
    held_at         timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE projection_held_erasures ENABLE ROW LEVEL SECURITY;
ALTER TABLE projection_held_erasures FORCE ROW LEVEL SECURITY;
CREATE POLICY projection_held_erasures_isolation ON projection_held_erasures
    USING (tenant_id = NULLIF(current_setting('trstctl.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('trstctl.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON projection_held_erasures TO trstctl_app;
