-- Single-operator mode for automatic access review: an automatic review rule
-- or an access bundle's standing approval saved with the explicit mark may
-- approve its own author's run, while the tenant's single-operator standing
-- holds (checked live at each use). Every row recorded before this migration
-- was saved without the mark.
ALTER TABLE pam_auto_approval_rules
    ADD COLUMN IF NOT EXISTS sole_operator boolean NOT NULL DEFAULT false;
ALTER TABLE access_bundle_standing_approvals
    ADD COLUMN IF NOT EXISTS sole_operator boolean NOT NULL DEFAULT false;
