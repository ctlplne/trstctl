-- SPDX-License-Identifier: BUSL-1.1
-- A saved forest and a historical queue event grant no permission to read.
-- Keep the legacy read_id so signed pages can still be replayed.
ALTER TABLE adcs_forests
    ADD COLUMN schedule_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN read_mode text NOT NULL DEFAULT 'legacy' CHECK (read_mode IN ('legacy','manual','scheduled')),
    ADD COLUMN read_page integer NOT NULL DEFAULT 0;

-- Both waiting jobs and live leases from the previous reader must stay
-- dormant, including if the operator later enables a fresh schedule.
UPDATE outbox
   SET status = 'cancelled', agent_recalled_at = coalesce(agent_recalled_at, now()),
       last_error = 'adcs_forest_read_requires_new_request'
 WHERE destination = 'adcs.forest_read' AND status = 'pending'
   AND claim_completed_at IS NULL AND NOT starts_with(idempotency_key, 'adcs-forest-read-v2:');
