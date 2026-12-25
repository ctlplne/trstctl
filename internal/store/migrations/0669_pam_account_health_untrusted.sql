-- A target whose certificate its provider does not trust now reads untrusted
-- in its credential health, not error: the status check admits the new class.
-- Existing rows hold classes 0483 admitted, which it still admits.

ALTER TABLE pam_account_health
    DROP CONSTRAINT IF EXISTS pam_account_health_status_check;

ALTER TABLE pam_account_health
    ADD CONSTRAINT pam_account_health_status_check
        CHECK (status IN ('healthy', 'rejected', 'expired', 'locked', 'unreachable', 'untrusted', 'error', 'not_supported', 'lockout_risk')) NOT VALID;

ALTER TABLE pam_account_health
    VALIDATE CONSTRAINT pam_account_health_status_check;
