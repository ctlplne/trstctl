-- SPDX-License-Identifier: BUSL-1.1
-- Item IDs for creates whose outcome has not been recorded yet. A retry
-- may read these CIs, but an empty search cannot authorize another POST.
ALTER TABLE cmdb_sync_instances ADD COLUMN IF NOT EXISTS pending_creates text[] NOT NULL DEFAULT '{}';
