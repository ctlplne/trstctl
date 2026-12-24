-- A fact in the cryptographic inventory says who last saw it and when. A fact that a scan agent or
-- a host agent reported names that observer; a fact the control plane read itself names none.
ALTER TABLE crypto_assets
    ADD COLUMN IF NOT EXISTS observed_by text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_observed_at timestamptz;
