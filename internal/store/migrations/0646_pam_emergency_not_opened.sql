-- An emergency opening that could not complete is recorded as not opened, so
-- a grant never says access was given when none was. Projected from
-- pam.emergency.failed.
ALTER TABLE pam_emergency_grants DROP CONSTRAINT IF EXISTS pam_emergency_grants_review_status_check;
ALTER TABLE pam_emergency_grants
    ADD CONSTRAINT pam_emergency_grants_review_status_check
    CHECK (review_status IN ('pending', 'reviewed', 'not_opened'));
