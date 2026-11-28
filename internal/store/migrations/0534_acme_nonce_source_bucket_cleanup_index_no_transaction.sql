-- migrate: no-transaction
-- Keep tenant-local idle source cleanup bounded as rate-limit history grows.
CREATE INDEX CONCURRENTLY IF NOT EXISTS rate_limits_acme_nonce_cleanup_idx
    ON rate_limits (tenant_id, updated_at)
    WHERE bucket LIKE 'acme:nonce-source:%';
