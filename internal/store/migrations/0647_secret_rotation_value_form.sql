-- The first static rotation can change what a secret holds, for example from a password to a
-- connection URL. The schedule keeps whether its creator accepted that, so that one written
-- before the question was asked does not change the value under a running application.

ALTER TABLE secret_rotation_schedules
    ADD COLUMN IF NOT EXISTS value_form_accepted boolean NOT NULL DEFAULT false;

-- A run may end with these texts too. The two of dynamic leases were missing: the run of such a
-- schedule could not be recorded, and it held up every later schedule of its tenant.
ALTER TABLE secret_rotation_schedules
    DROP CONSTRAINT IF EXISTS secret_rotation_schedules_last_error_closed_chk;
ALTER TABLE secret_rotation_schedules
    ADD CONSTRAINT secret_rotation_schedules_last_error_closed_chk
    CHECK (last_error IN (
        '',
        'connector delivery failed',
        'application-secret approval is no longer usable',
        'no such secret',
        'resource not found',
        'approval requester cannot approve their own request',
        'approval request expired',
        'approval request superseded',
        'approval authority already consumed',
        'approval target version or state drifted',
        'approval request has not reached quorum',
        'connector rotation target is required',
        'secret sync target is not configured',
        'connector rotation old_ref must be version:<n>',
        'connector rotation old_ref does not name the current version',
        'dynamic-lease rotation is unavailable until its issue, delivery, and predecessor retirement phases share one durable worker command',
        'scheduled static-provider rotation is unavailable until a durable worker owns stage, cutover, verification, rollback, and retirement',
        'scheduled static-provider rotation is unavailable: the provider does not allow static rotation',
        'scheduled rotation failed',
        'scheduled rotation rollback failed',
        'scheduled rotation is unavailable',
        'scheduled dynamic-lease rotation is unavailable: the provider cannot issue and verify this lease',
        'old_ref must be none or an active lease of this provider for the role the secret names',
        'the rotation would change the form of the secret value, for example from a password to a connection URL; preview it, then save the schedule with accept_value_form_change once every consumer can read the new form'
    ));
