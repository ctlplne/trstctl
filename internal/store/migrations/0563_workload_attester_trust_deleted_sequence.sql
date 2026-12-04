-- M0066: the event sequence of the newest delete of a trust source, kept per
-- (tenant_id, source_id) after the source row is gone. A replayed older upsert
-- is compared with it and skipped, so a deleted source is never re-inserted,
-- even when no completed command row exists for it.
ALTER TABLE workload_attester_trust_commands
    ADD COLUMN IF NOT EXISTS deleted_sequence bigint NOT NULL DEFAULT 0;
