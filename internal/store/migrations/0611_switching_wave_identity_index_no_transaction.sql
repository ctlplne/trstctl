-- migrate: no-transaction
-- First issuance reads the live handoff by identity ID before preparing a CSR.
CREATE INDEX CONCURRENTLY IF NOT EXISTS switching_wave_rows_live_identity_idx
    ON switching_wave_rows (tenant_id, identity_id) WHERE live;

-- Identity names can be long on historical rows. A fixed-size hash key also
-- supports case-insensitive DNS lookup without limiting those stored names.
CREATE INDEX CONCURRENTLY IF NOT EXISTS identities_live_name_folded_idx
    ON identities USING hash (lower(name)) WHERE status NOT IN ('revoked', 'retired');
