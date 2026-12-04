-- migrate: no-transaction
-- Revoking a machine session finds the tokens it minted by their minted_via
-- value without scanning the tenant's token inventory (M0021).
CREATE INDEX CONCURRENTLY IF NOT EXISTS api_tokens_minted_via_idx
    ON api_tokens (tenant_id, minted_via)
    WHERE minted_via <> '';
