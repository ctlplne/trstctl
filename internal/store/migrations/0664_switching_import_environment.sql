-- The environment that an export names for an owner, kept with the row so that the owner an import creates carries it.
ALTER TABLE switching_import_rows ADD COLUMN IF NOT EXISTS environment text NOT NULL DEFAULT '';
