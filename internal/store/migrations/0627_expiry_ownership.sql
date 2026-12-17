-- SPDX-License-Identifier: BUSL-1.1
-- Keep the first assignment in each consecutive run of the same owner.
-- Reconfirming an owner must not reset their response deadline. Moving
-- away and back must invalidate the old request even between sweeps.
ALTER TABLE ownership_assignments ADD COLUMN owner_since_seq bigint;

-- The timer index already covers the outstanding personal notices. Avoid
-- decoding opaque outbox payloads in the scheduler or the inbox.
ALTER TABLE outbox ADD COLUMN expiry_certificate_id uuid,
                   ADD COLUMN expiry_identity_id uuid,
                   ADD COLUMN expiry_owner_since_seq bigint;
