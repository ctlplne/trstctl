-- migrate: no-transaction
-- Replay looks for an offboard witness for every event. All destruction jobs
-- for the tenant need validation, including pending and failed deliveries.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_event_key_destruction_replay_idx
    ON outbox (tenant_id) WHERE destination = 'eventprivacy.destroy';
