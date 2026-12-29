-- Whether the single operator whose decision on an issuance request stands for the signing
-- approval still held that standing when the signing request was made: "confirmed" or "lapsed".
-- Empty for a request made before this was recorded, and for every request that no such
-- decision covers. A rebuild reads it from the event instead of asking again.
ALTER TABLE operation_approval_requests
    ADD COLUMN IF NOT EXISTS intake_standing text NOT NULL DEFAULT '' CHECK (intake_standing IN ('', 'confirmed', 'lapsed'));
