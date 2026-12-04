-- C0207: a gauge bucket keeps the highest sample of its hour beside the latest
-- one, and the instant that latest sample was taken. Usage evidence bills the
-- period's peak, so a brief dip before the period end no longer lowers the
-- figure, and recounts the closing sample at its own instant, so a change
-- between the last sample and the period end no longer reads as a divergence.
-- A bucket written before this migration has neither value and is read as
-- before: its stored value is its peak and it is recounted at the period end.

-- online-safe: adding nullable columns without a default is a catalog-only change, with no table rewrite
ALTER TABLE provider_usage_meters ADD COLUMN IF NOT EXISTS peak bigint;
-- online-safe: adding nullable columns without a default is a catalog-only change, with no table rewrite
ALTER TABLE provider_usage_meters ADD COLUMN IF NOT EXISTS sampled_at timestamptz;

COMMENT ON COLUMN provider_usage_meters.peak IS
    'Highest gauge sample in this hour bucket; NULL for counters and for buckets written before C0207';
COMMENT ON COLUMN provider_usage_meters.sampled_at IS
    'Instant the latest gauge sample (value) was taken; NULL for counters and for buckets written before C0207';
