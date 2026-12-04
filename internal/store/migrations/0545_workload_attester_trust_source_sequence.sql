-- SPDX-License-Identifier: BUSL-1.1

-- The event sequence that last wrote a trust source. A replayed older event
-- (the tail projector re-applies events the request already projected) is
-- compared with it and skipped, so superseded keys, roots or pins are never
-- restored, even briefly.
ALTER TABLE workload_attester_trust_sources
    ADD COLUMN IF NOT EXISTS last_event_sequence bigint NOT NULL DEFAULT 0;

COMMENT ON COLUMN workload_attester_trust_sources.last_event_sequence IS
    'Sequence of the newest event applied to this row; an event at or below it is a replay.';
