-- migrate: no-transaction
-- The certificate page finds the host job behind a certificate. Jobs of a run that a person
-- leads carry their own role and need the same index as other host renewals.
CREATE INDEX CONCURRENTLY IF NOT EXISTS outbox_led_host_binding_job_idx
    ON outbox (tenant_id, id)
    WHERE destination = 'endpoint.renew' AND required_agent_role = 'host_led';
