-- SPDX-License-Identifier: BUSL-1.1
-- Keep the original acceptance time when a later action changes the
-- projected state. The projector carries forward an existing acceptance
-- on its next transition. Do not invent a date for pre-upgrade handoffs.
ALTER TABLE notification_responses ADD COLUMN accepted_at timestamptz;
