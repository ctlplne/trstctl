-- SPDX-License-Identifier: BUSL-1.1
-- A cleared policy keeps its revision. A delayed edit from an earlier
-- shift cannot silently reinstate that responder. Never assign inventory.
CREATE TABLE expiry_interim_responders (
    tenant_id uuid PRIMARY KEY,
    responder_id uuid,
    revision uuid NOT NULL,
    last_event_sequence bigint NOT NULL CHECK (last_event_sequence > 0)
);
ALTER TABLE expiry_interim_responders ENABLE ROW LEVEL SECURITY;
ALTER TABLE expiry_interim_responders FORCE ROW LEVEL SECURITY;
CREATE POLICY expiry_interim_responders_isolation ON expiry_interim_responders
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON expiry_interim_responders TO trstctl_app;

-- Only personal requests and the final unanswered team message carry
-- this binding. A permanent assignment always ends the interim shift.
ALTER TABLE outbox ADD COLUMN expiry_interim boolean NOT NULL DEFAULT false;
