-- Single-operator mode: a requester's approval of their own request, allowed
-- only while the tenant has the mode on and nobody else can operate it. The
-- decision row is marked so it is never read as a second person's approval.
ALTER TABLE operation_approval_decisions
    ADD COLUMN IF NOT EXISTS sole_operator boolean NOT NULL DEFAULT false;
