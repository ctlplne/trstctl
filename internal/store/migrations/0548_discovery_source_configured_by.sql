-- C0376: a discovery source records who last saved it, so a relay's redemption
-- of the credentials it names (SSH collection, AD CS inventory) re-checks that
-- member's current secrets:read. A source saved before this migration has no
-- configurer and redeems nothing until it is saved again.

-- online-safe: a constant-default column add is a catalog-only change on PostgreSQL 11 and later, with no table rewrite
ALTER TABLE discovery_sources ADD COLUMN IF NOT EXISTS configured_by text NOT NULL DEFAULT '';

COMMENT ON COLUMN discovery_sources.configured_by IS
    'Subject of the discovery.source.upserted event actor; empty for a source saved before C0376, whose credential references are not redeemed until it is saved again';
