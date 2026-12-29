-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- A withdrawal runs with the rights of whoever decided it and of the access key
-- they used, so each decision names its key ('' for a sign-in in the console).
-- An exception that is ended by hand also names who ended it.
ALTER TABLE access_campaigns ADD COLUMN IF NOT EXISTS requested_key text NOT NULL DEFAULT '';
ALTER TABLE access_campaign_items ADD COLUMN IF NOT EXISTS decided_key text NOT NULL DEFAULT '';
ALTER TABLE access_campaign_exceptions ADD COLUMN IF NOT EXISTS granted_key text NOT NULL DEFAULT '';
ALTER TABLE access_campaign_exceptions ADD COLUMN IF NOT EXISTS ended_by text NOT NULL DEFAULT '';
ALTER TABLE access_campaign_exceptions ADD COLUMN IF NOT EXISTS ended_key text NOT NULL DEFAULT '';
