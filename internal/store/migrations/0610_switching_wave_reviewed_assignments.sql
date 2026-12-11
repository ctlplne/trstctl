-- Older waves can still replay the original request. Only a later event
-- supplies enough reviewed routing information to resume from its receipt.
ALTER TABLE switching_waves ADD COLUMN reviewed_assignments jsonb
    CHECK (reviewed_assignments IS NULL OR
           (jsonb_typeof(reviewed_assignments) = 'array'
            AND jsonb_array_length(reviewed_assignments) BETWEEN 1 AND 100)),
    ADD COLUMN handoff_completed_at timestamptz;
