-- SPDX-License-Identifier: BUSL-1.1
-- A deleted discovery source keeps its row, so that what it found can stay beside it.
ALTER TABLE discovery_sources ADD COLUMN deleted_at timestamptz;
