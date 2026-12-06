-- Single-operator mode: a ceremony opener's approval of their own CA ceremony,
-- allowed only while the tenant has the mode on and nobody else can operate it.
-- The approval row is marked so it is never read as a second custodian's vote;
-- one such approval stands for the ceremony's whole threshold.
ALTER TABLE ca_ceremony_approvals
    ADD COLUMN IF NOT EXISTS sole_operator boolean NOT NULL DEFAULT false;
