-- A missing requirement means the source export did not specify one.
-- Existing imports retain their original review and destination policy.
ALTER TABLE switching_import_rows ADD COLUMN cutover_approval_required boolean;
