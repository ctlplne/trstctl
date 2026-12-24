-- SPDX-License-Identifier: BUSL-1.1

-- A scan that ends tells the operator once what it found urgent. Each finding
-- remembers the band it was last reported in, so a later scan that sees the
-- same finding unchanged says nothing, and one that sees it get worse does.
ALTER TABLE discovery_findings
    ADD COLUMN IF NOT EXISTS alert_reported text NOT NULL DEFAULT '';
