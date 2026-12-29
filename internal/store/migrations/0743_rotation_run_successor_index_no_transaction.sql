-- SPDX-License-Identifier: BUSL-1.1
-- migrate: no-transaction
-- Whose renewal made a certificate: the run of a renewal names both.
CREATE INDEX CONCURRENTLY IF NOT EXISTS lifecycle_rotation_runs_successor_idx
    ON lifecycle_rotation_runs (tenant_id, successor_fingerprint) WHERE successor_fingerprint <> '';
