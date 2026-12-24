-- A person can end a halted migration run with a reason; it then no longer counts as open work.
-- Every status that the old check admitted is still admitted.
ALTER TABLE migration_runs DROP CONSTRAINT migration_runs_status_chk;
ALTER TABLE migration_runs ADD CONSTRAINT migration_runs_status_chk
    CHECK (status IN ('planned', 'running', 'paused', 'halted', 'rolling_back', 'rolled_back', 'complete', 'ended'));
