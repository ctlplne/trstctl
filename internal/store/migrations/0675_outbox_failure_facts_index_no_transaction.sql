-- migrate: no-transaction
-- Home asks which channels have notices waiting after a failed attempt. Few rows of the queue carry
-- the facts of a failure, so a partial index answers that without reading the whole queue.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_failure_facts_idx
    ON outbox (tenant_id) WHERE last_error_facts IS NOT NULL;
