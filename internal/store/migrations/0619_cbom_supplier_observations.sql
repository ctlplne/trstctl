-- The event projection keeps only selected public CycloneDX facts.
-- Existing observations have no source document evidence. Leave them unknown.
ALTER TABLE crypto_assets ADD COLUMN IF NOT EXISTS supplier_observation jsonb;
