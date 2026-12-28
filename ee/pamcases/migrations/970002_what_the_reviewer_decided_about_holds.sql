-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- What the reviewer who closed a case decided about its holds (keep or
-- release): the lead cannot undo a "keep". And what of the sessions they could
-- not read, which the signed export names.
ALTER TABLE pam_cases ADD COLUMN IF NOT EXISTS review_holds text NOT NULL DEFAULT '';
ALTER TABLE pam_cases ADD COLUMN IF NOT EXISTS review_unseen text[] NOT NULL DEFAULT '{}';
