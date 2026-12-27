-- A key that a person without a member record made for themselves rests when
-- their last sign-in is older than this. Projected from tenant.personal_keys.set.
ALTER TABLE tenant_personal_keys ADD COLUMN IF NOT EXISTS sign_in_max_age_seconds bigint NOT NULL DEFAULT 2592000;
