-- Whether people make keys for their own assistants: 'off' leaves that to administrators, 'read' allows keys that
-- only read, 'propose' also keys that can propose changes. Projected from tenant.personal_keys.set.
ALTER TABLE tenant_personal_keys ADD COLUMN IF NOT EXISTS assistant_keys text NOT NULL DEFAULT 'read'
    CHECK (assistant_keys IN ('off', 'read', 'propose'));
