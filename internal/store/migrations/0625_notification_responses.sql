-- SPDX-License-Identifier: BUSL-1.1
-- Keep the durable wake-up on the personal delivery. Marking an alert read
-- affects neither this timer nor the separately projected response.
ALTER TABLE outbox ADD COLUMN expiry_due_at timestamptz,
                   ADD COLUMN expiry_responder_ref text;

CREATE TABLE notification_responses (
  tenant_id uuid NOT NULL,
  notice_key text NOT NULL,
  certificate_id uuid NOT NULL,
  owner_id uuid NOT NULL,
  state text NOT NULL CHECK (state IN ('accepted','escalated','handed_off','exhausted','changed')),
  decided_at timestamptz NOT NULL,
  actor_ref text NOT NULL,
  next_key text NOT NULL,
  last_event_sequence bigint NOT NULL,
  PRIMARY KEY (tenant_id, notice_key)
);
ALTER TABLE notification_responses ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_responses FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_responses_isolation ON notification_responses
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_responses TO trstctl_app;
