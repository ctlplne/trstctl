-- SPDX-License-Identifier: BUSL-1.1
-- A read-back grant is bound to the exact retained child command and
-- issuer evidence. No pre-existing delivery is granted recovery.
ALTER TABLE outbox ADD COLUMN vault_recovery_sha256 text
 CHECK (vault_recovery_sha256 IS NULL OR
 (destination='external-ca.issue' AND vault_recovery_sha256 ~ '^[0-9a-f]{64}$'));
