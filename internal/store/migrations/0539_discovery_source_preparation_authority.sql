-- SPDX-License-Identifier: BUSL-1.1

-- Older source declarations have no evidence that their author held the
-- identity and connector write permissions needed to prepare a target.
ALTER TABLE discovery_sources
    ADD COLUMN preparation_authorized boolean NOT NULL DEFAULT false;
