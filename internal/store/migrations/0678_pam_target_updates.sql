-- SPDX-License-Identifier: BUSL-1.1
-- A registered target can be changed. revision stops one editor from silently
-- undoing another's change, and updated_at stops a session that was approved
-- before the change from reading the new destination. Snapshots taken before
-- these columns existed restore NULL: revision 1, never changed.
ALTER TABLE pam_targets ADD COLUMN revision bigint DEFAULT 1;
ALTER TABLE pam_targets ADD COLUMN updated_at timestamptz;
