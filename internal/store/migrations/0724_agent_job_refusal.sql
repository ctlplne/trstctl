-- Why the control plane refused to sign for a host's job, in its own words. The host's
-- report of the failure carries only a fixed phrase; the history shows this reason.
ALTER TABLE outbox
    ADD COLUMN IF NOT EXISTS agent_refusal text NOT NULL DEFAULT '';
