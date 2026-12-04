-- M0018: the sign-in e-mail each break-glass approver presented. Without
-- Provider SCIM one person can hold two raw login subjects; the two approvers
-- are also compared by e-mail. Empty for approvals recorded before this column
-- and for approvers whose sign-in carried no e-mail. Projected from the
-- break-glass grant events.
ALTER TABLE provider_breakglass_grants
    ADD COLUMN IF NOT EXISTS consented_by_email text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS consented_by_2_email text NOT NULL DEFAULT '';
