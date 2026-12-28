-- SPDX-License-Identifier: BUSL-1.1
-- A certificate that was taken back after a restore has no owner when nothing says who answered
-- for it. When it came back is kept, so that it stays on the list of what needs a person.
ALTER TABLE certificates ADD COLUMN IF NOT EXISTS taken_back_at timestamptz;
