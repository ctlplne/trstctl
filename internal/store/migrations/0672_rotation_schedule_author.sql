-- SPDX-License-Identifier: BUSL-1.1
-- A scheduled rotation asks for its review in the name of the schedule. The person who made the
-- schedule is not a second person for it: this column holds the reference to that person, the
-- one that api_tokens keeps of a token's maker. Empty means that the event names nobody.
ALTER TABLE secret_rotation_schedules
    ADD COLUMN IF NOT EXISTS defined_by_ref text NOT NULL DEFAULT '';
