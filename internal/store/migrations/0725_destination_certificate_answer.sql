-- A person's word that the certificate which a scan reported in a destination's files is
-- theirs. Projection of deployment_target.certificate_confirmed.
ALTER TABLE deployment_targets
    ADD COLUMN IF NOT EXISTS answered_certificate_sha256 text NOT NULL DEFAULT '';
ALTER TABLE deployment_targets
    ADD COLUMN IF NOT EXISTS answered_word_only boolean NOT NULL DEFAULT false;
