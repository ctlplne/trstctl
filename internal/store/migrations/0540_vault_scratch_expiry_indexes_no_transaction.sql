-- migrate: no-transaction
-- Keep cross-tenant maintenance scans ordered by expiry without blocking
-- writes while an existing installation adds the indexes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS secret_shares_global_expiry_idx
    ON secret_shares (expires_at, tenant_id, token_sha256);

CREATE INDEX CONCURRENTLY IF NOT EXISTS vault_cubbyhole_global_expiry_idx
    ON vault_cubbyhole (expires_at, tenant_id, token_sha256, path);

CREATE INDEX CONCURRENTLY IF NOT EXISTS vault_cubbyhole_global_age_idx
    ON vault_cubbyhole (created_at, tenant_id, token_sha256, path);

CREATE INDEX CONCURRENTLY IF NOT EXISTS vault_cubbyhole_token_owner_idx
    ON vault_cubbyhole (tenant_id, token_sha256);
