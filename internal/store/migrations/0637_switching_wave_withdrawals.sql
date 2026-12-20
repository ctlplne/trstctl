-- SPDX-License-Identifier: BUSL-1.1
-- Version one rollback events have no withdrawal evidence. A recorded
-- zero means the rollback found no queued work to withdraw or recall.
ALTER TABLE switching_waves
    ADD COLUMN rollback_withdrawn bigint
    CHECK (rollback_withdrawn >= 0 AND (rollback_withdrawn IS NULL OR status = 'rolled_back'));
