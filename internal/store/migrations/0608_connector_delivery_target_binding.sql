-- Retain public destination evidence after the completed command is reclaimed.
-- Nullable columns keep receipts from older event versions replayable.
ALTER TABLE connector_delivery_receipts
    ADD COLUMN bound_target_id uuid,
    ADD COLUMN command_queued_at timestamptz;
