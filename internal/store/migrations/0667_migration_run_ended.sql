-- A halted migration run can be ended by a person with a reason; the run then holds nothing.
ALTER TABLE migration_runs DROP CONSTRAINT migration_runs_status_chk;
ALTER TABLE migration_runs ADD CONSTRAINT migration_runs_status_chk
    CHECK (status IN ('planned', 'running', 'paused', 'halted', 'rolling_back', 'rolled_back', 'complete', 'ended'));
