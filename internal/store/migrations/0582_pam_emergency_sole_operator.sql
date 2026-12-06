-- Single-operator mode for emergency access: a lone operator may name
-- themself an emergency responder, and the lone responder may review their own
-- emergency access, only on an explicit mark that is checked live and
-- recorded. Every row recorded before this migration was made by two people.
ALTER TABLE pam_emergency_responders
    ADD COLUMN IF NOT EXISTS sole_operator boolean NOT NULL DEFAULT false;
ALTER TABLE pam_emergency_grants
    ADD COLUMN IF NOT EXISTS review_sole_operator boolean NOT NULL DEFAULT false;
