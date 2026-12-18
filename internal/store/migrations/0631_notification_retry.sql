-- SPDX-License-Identifier: BUSL-1.1
-- The last manual retry consumed by this delivery. Leave existing rows
-- untouched. Replay must not reset a later failure on the very same row.
ALTER TABLE outbox ADD COLUMN notification_retry_id text;
