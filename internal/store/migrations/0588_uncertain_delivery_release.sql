-- Operator release of an uncertain delivery.
--
-- A delivery whose outcome stayed unknown after a remote call (a timeout or a
-- dropped connection once the request had been sent) keeps a marker in
-- outbox.receiver_pending_ids, and an agent-claimed job whose attempt never
-- produced a verified signed receipt keeps its attempt unresolved. Both refuse
-- tenant suspension, erasure and in-place restore, and nothing time-based may
-- clear them: a later success proves nothing about an earlier stalled worker.
--
-- An operator release is the one way out. It is a governed, approved command
-- recorded as an outbox.uncertain_delivery.released event; its projection clears
-- exactly the markers the event names and records each abandoned agent attempt
-- here. An operator's abandon record is a separate fact from an agent's signed
-- receipt and never stands in for one; the quiescence checks count both.

-- When the newest marker was added. A release is refused until the delivery
-- timeout and lease have both run out past this instant, so live work is never
-- released. Null for a marker that predates this column: those are old enough.
ALTER TABLE outbox ADD COLUMN IF NOT EXISTS receiver_marker_at timestamptz;

CREATE TABLE IF NOT EXISTS agent_job_operator_releases (
    tenant_id   uuid        NOT NULL,
    job_id      bigint      NOT NULL,
    attempt     integer     NOT NULL CHECK (attempt > 0),
    release_id  uuid        NOT NULL,
    released_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, job_id, attempt)
);
ALTER TABLE agent_job_operator_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_job_operator_releases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agent_job_operator_releases_isolation ON agent_job_operator_releases;
CREATE POLICY agent_job_operator_releases_isolation ON agent_job_operator_releases
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON agent_job_operator_releases TO trstctl_app;
