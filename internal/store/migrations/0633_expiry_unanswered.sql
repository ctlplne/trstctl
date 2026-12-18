-- SPDX-License-Identifier: BUSL-1.1
-- Retain the final team delivery after all personal deadlines expired. A
-- newer owner assignment may need a new personal request. Arm the existing
-- contact cursor only when both linked notices and their exact decision
-- still exist for the same tenant and active certificate. No mail is sent
-- until the worker verifies the new assignment and recipient under RLS.
UPDATE outbox AS team
   SET expiry_certificate_id = d.certificate_id,
       expiry_identity_id = prior.expiry_identity_id,
       expiry_owner_since_seq = prior.expiry_owner_since_seq,
       expiry_contact_checked_at = d.decided_at
  FROM notification_responses AS d
  JOIN outbox AS prior
    ON prior.tenant_id = d.tenant_id AND prior.idempotency_key = d.notice_key
   AND prior.destination = 'notification.expiry_owner'
   AND split_part(prior.idempotency_key, ':', 2) = d.certificate_id::text
   AND (prior.expiry_certificate_id IS NULL OR prior.expiry_certificate_id = d.certificate_id)
  JOIN certificates AS c
    ON c.tenant_id = d.tenant_id AND c.id = d.certificate_id
   AND c.status = 'active' AND c.not_after > CURRENT_TIMESTAMP
   AND c.issuance_idempotency_key NOT LIKE 'ephemeral-issue:%'
 WHERE team.tenant_id = d.tenant_id
   AND d.state = 'exhausted'
   AND team.destination = 'notification.expiry'
   AND team.idempotency_key = d.next_key
   AND split_part(d.next_key, ':', 1) = 'expiry-unanswered'
   AND split_part(d.next_key, ':', 2) = d.certificate_id::text
   AND team.expiry_certificate_id IS NULL
   AND team.expiry_contact_checked_at IS NULL;
