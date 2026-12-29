-- SPDX-License-Identifier: BUSL-1.1
-- What the receiver of a queued command answered when it last refused it, cleaned and
-- bounded, and how often it has refused. A person reads it beside the waiting job.
ALTER TABLE outbox ADD COLUMN refusals integer NOT NULL DEFAULT 0;
ALTER TABLE outbox ADD COLUMN refusal_reason text NOT NULL DEFAULT '';
-- A scoped sync may keep a value that somebody changed at the target until a person decides.
ALTER TABLE secret_scoped_syncs ADD COLUMN hold_outside_change boolean NOT NULL DEFAULT false;
