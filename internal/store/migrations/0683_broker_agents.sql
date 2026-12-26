-- Who an agent ID belongs to: the one workload (attestation method and subject,
-- or a subject pattern a person registered) that may ask for identities under it,
-- with the limits the registration holds. agent_key is the agent ID without
-- letter case, so that another spelling of an ID is not another ID.
-- Projections of broker.agent.bound, .registered, .released and .withdrawn.
CREATE TABLE IF NOT EXISTS broker_agents (
    tenant_id       uuid        NOT NULL,
    agent_key       text        NOT NULL,
    agent_id        text        NOT NULL,
    state           text        NOT NULL CHECK (state IN ('active', 'released', 'withdrawn')),
    registered      boolean     NOT NULL DEFAULT false,
    method          text        NOT NULL DEFAULT '',
    subject         text        NOT NULL DEFAULT '',
    subject_pattern boolean     NOT NULL DEFAULT false,
    issuer          text        NOT NULL DEFAULT '',
    scopes          jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(scopes) = 'array'),
    max_ttl_seconds bigint      NOT NULL DEFAULT 0 CHECK (max_ttl_seconds >= 0),
    requesters      jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(requesters) = 'array'),
    principals      jsonb       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(principals) = 'array'),
    bound_source    text        NOT NULL DEFAULT '',
    updated_by      text        NOT NULL DEFAULT '',
    reason          text        NOT NULL DEFAULT '',
    updated_at      timestamptz NOT NULL,
    revision        bigint      NOT NULL CHECK (revision > 0),
    event_sequence  bigint      NOT NULL CHECK (event_sequence > 0),
    PRIMARY KEY (tenant_id, agent_key)
);
ALTER TABLE broker_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE broker_agents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS broker_agents_isolation ON broker_agents;
CREATE POLICY broker_agents_isolation ON broker_agents
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON broker_agents TO trstctl_app;
