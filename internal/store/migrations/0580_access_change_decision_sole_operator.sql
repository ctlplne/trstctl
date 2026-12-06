-- Single-operator mode: a requester's approval of their own access change
-- request, allowed only while the tenant has the mode on and nobody else can
-- operate it. The decision row is marked so it is never read as an independent
-- approval. The required_approvals CHECK on the request stands unchanged.
ALTER TABLE access_change_request_decisions
    ADD COLUMN IF NOT EXISTS sole_operator boolean NOT NULL DEFAULT false;
