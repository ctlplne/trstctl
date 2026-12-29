-- SPDX-License-Identifier: BUSL-1.1
-- Operational cursor on the original team warning. NULL means no pending
-- search. Changing the cursor never changes the payload or its receipt.
ALTER TABLE outbox ADD COLUMN expiry_contact_checked_at timestamptz;

-- Before this migration only the opt-in path recorded the exact warning
-- below. A group-only installation never requested personal delivery.
-- Match the JSON field as bytes (outbox also contains non-JSON commands).
-- The worker validates the decoded envelope and the live leaf under RLS.
UPDATE outbox AS warning
   SET expiry_certificate_id = c.id, expiry_contact_checked_at = warning.created_at
  FROM certificates c
 WHERE warning.tenant_id = c.tenant_id
   AND warning.destination = 'notification.expiry'
   AND warning.idempotency_key = 'expiry:' || c.id::text
   AND c.status = 'active' AND c.not_after > CURRENT_TIMESTAMP
   AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
   AND position(convert_to('"detail":"certificate expiring within the alert window. No eligible personal contact. Check owner attestation, active members, permitted domains and backups."', 'UTF8') in warning.payload) > 0
   AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.tenant_id=c.tenant_id
                   AND p.idempotency_key='expiry-person:' || c.id::text)
   AND NOT EXISTS (SELECT 1 FROM notification_responses r WHERE r.tenant_id=c.tenant_id
                   AND r.notice_key='expiry-person:' || c.id::text);
