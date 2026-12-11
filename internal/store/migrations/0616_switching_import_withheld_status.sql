-- Keep ineligible source rows in the import receipt, outside watch and handoff.
ALTER TABLE switching_import_rows DROP CONSTRAINT IF EXISTS switching_import_rows_outcome_check;
ALTER TABLE switching_import_rows ADD CONSTRAINT switching_import_rows_outcome_check
    CHECK (outcome IN ('mapped', 'mapped_with_gaps', 'duplicate', 'unparseable', 'expired', 'withheld'));
