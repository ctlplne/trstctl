-- SPDX-License-Identifier: BUSL-1.1
-- Older binaries kept the settings digest across a stop. Without a known
-- preview time an upgraded, stopped instance must be previewed again.
ALTER TABLE cmdb_sync_instances ADD COLUMN IF NOT EXISTS previewed_at timestamptz;
