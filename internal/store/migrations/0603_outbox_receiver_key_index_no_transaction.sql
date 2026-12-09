-- migrate: no-transaction
-- An enqueue or delivery lookup checks the receiver key across all destinations
-- of its tenant. Retained keys can exceed the btree entry size. A hash index
-- accepts those keys and PostgreSQL rechecks exact equality and tenant scope.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_receiver_key_idx
    ON outbox USING hash (idempotency_key);
