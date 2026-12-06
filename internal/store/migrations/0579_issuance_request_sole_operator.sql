-- Single-operator mode: a requester's approval of their own issuance request,
-- allowed only while the tenant has the mode on and nobody else can operate it.
-- The request row is marked so the decision is never read as an independent one.
ALTER TABLE issuance_requests
    ADD COLUMN IF NOT EXISTS sole_operator boolean NOT NULL DEFAULT false;
