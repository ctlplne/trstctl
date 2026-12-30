-- SPDX-License-Identifier: BUSL-1.1
-- Older registrations, next collection dates and queued bundles carry no
-- authorization to run. Only a new decision or a new submission may start work.
ALTER TABLE estate_installations
    ADD COLUMN IF NOT EXISTS schedule_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS schedule_sequence bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS collect_once boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS collect_sequence bigint NOT NULL DEFAULT 0;

-- An older binary can replace an upload without setting these columns.
-- Bind the admission to this receipt and, for automatic work, this schedule.
ALTER TABLE estate_uploads
    ADD COLUMN IF NOT EXISTS authorized_at timestamptz,
    ADD COLUMN IF NOT EXISTS schedule_sequence bigint;
