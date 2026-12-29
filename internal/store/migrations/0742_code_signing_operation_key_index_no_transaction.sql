-- SPDX-License-Identifier: BUSL-1.1
-- migrate: no-transaction
-- The list of one key's signatures (0741).
CREATE INDEX CONCURRENTLY IF NOT EXISTS code_signing_operations_key_idx
    ON code_signing_operations (tenant_id, key_id) WHERE status = 'completed' AND mode = 'key';
