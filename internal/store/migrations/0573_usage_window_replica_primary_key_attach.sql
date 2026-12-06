-- SPDX-License-Identifier: BUSL-1.1

-- C0079: the usage window is per replica, so the replica is part of its key.

-- online-safe: attach the already-valid 0572 index, with every key column already NOT NULL so nothing is scanned, and populated before/after proof in TestMigration0573AttachesTheReplicaKeyToPopulatedUsageWindows
ALTER TABLE credential_usage_windows
    DROP CONSTRAINT credential_usage_windows_pkey,
    ADD CONSTRAINT credential_usage_windows_pkey PRIMARY KEY
        USING INDEX credential_usage_windows_replica_uq;
