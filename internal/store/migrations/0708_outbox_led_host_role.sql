-- A run that a person leads puts a role of its own on its host jobs, host_led. This
-- release gives it to the claims of host agents. An older control plane gives it to nobody,
-- so it cannot take a step of a run whose record it does not read.
--
-- online-safe: the new constraint is added NOT VALID and then validated, which reads the
-- table without blocking writes; every earlier row already satisfies it.
ALTER TABLE outbox
    DROP CONSTRAINT IF EXISTS outbox_required_agent_role_known;
ALTER TABLE outbox
    ADD CONSTRAINT outbox_required_agent_role_known
    CHECK (required_agent_role IN ('', 'host', 'host_led', 'network', 'control_plane', 'gateway')) NOT VALID;
ALTER TABLE outbox
    VALIDATE CONSTRAINT outbox_required_agent_role_known;
