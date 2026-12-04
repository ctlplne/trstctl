-- C0376: an MDM poll schedule records who configured it, so each relay
-- redemption of its token re-checks that member's current secrets:read. A
-- schedule saved before this migration has no configurer and redeems nothing
-- until it is saved again.

-- online-safe: a constant-default column add is a catalog-only change on PostgreSQL 11 and later, with no table rewrite
ALTER TABLE mdm_poll_schedules ADD COLUMN IF NOT EXISTS configured_by text NOT NULL DEFAULT '';

COMMENT ON COLUMN mdm_poll_schedules.configured_by IS
    'Subject of the mdm.poll.configured event actor; empty for a schedule saved before C0376, which redeems no token until saved again';
