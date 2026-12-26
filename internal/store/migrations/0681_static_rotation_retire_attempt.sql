-- How often the retirement of a predecessor was asked for again after it ended as
-- retire_pending. Each try has its own events and its own outbox intent; the count
-- keeps an event of an earlier try from being applied to a later one.
ALTER TABLE secret_static_rotation_commands
    ADD COLUMN IF NOT EXISTS retire_attempt integer NOT NULL DEFAULT 0;
