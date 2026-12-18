-- SPDX-License-Identifier: BUSL-1.1
-- Historical acceptances predate this feature. Only a recovery event
-- can establish proof of completion.
ALTER TABLE notification_responses
  ADD COLUMN recovery jsonb,
  ADD COLUMN recovery_sequence bigint,
  ADD CONSTRAINT notification_recovery_version CHECK (
     (recovery IS NULL AND recovery_sequence IS NULL)
     OR (recovery IS NOT NULL AND recovery_sequence IS NOT NULL AND recovery_sequence>0
         AND recovery ? 'state' AND recovery->>'state' IN ('resolved','reopened')));
CREATE INDEX notification_recovery_watch ON notification_responses(tenant_id,notice_key)
  WHERE state='accepted' AND recovery->>'state'='resolved';
