-- SPDX-License-Identifier: BUSL-1.1
-- migrate: no-transaction
-- What a destination holds now, and where a certificate was put, without reading the
-- tenant's whole delivery history. An interrupted build leaves an invalid index, which the
-- first statement of each pair removes on retry.
DROP INDEX CONCURRENTLY IF EXISTS connector_delivery_receipts_tenant_target_idx;
CREATE INDEX CONCURRENTLY connector_delivery_receipts_tenant_target_idx
    ON connector_delivery_receipts (tenant_id, target, updated_at DESC);
DROP INDEX CONCURRENTLY IF EXISTS connector_delivery_receipts_tenant_fingerprint_idx;
CREATE INDEX CONCURRENTLY connector_delivery_receipts_tenant_fingerprint_idx
    ON connector_delivery_receipts (tenant_id, fingerprint);
