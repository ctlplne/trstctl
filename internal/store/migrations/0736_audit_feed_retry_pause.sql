-- A feed that fails waits longer each time. The count may be empty: a snapshot taken by an
-- earlier release has no such field.
ALTER TABLE audit_feed_destinations
    ADD COLUMN IF NOT EXISTS consecutive_failures integer DEFAULT 0;
