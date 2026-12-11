-- Names from the previous manager are retained for an operator to map during handoff.
ALTER TABLE switching_import_rows ADD COLUMN IF NOT EXISTS source_route jsonb;
