-- SPDX-License-Identifier: BUSL-1.1
-- Since when a unit of an ordered rollout has been seen holding each certificate that it
-- holds now: an object of fingerprint to time. Written only by projecting events.

ALTER TABLE ordered_rollout_units ADD COLUMN IF NOT EXISTS since jsonb NOT NULL DEFAULT '{}'::jsonb;
