-- The certificate request that an approval request was made for, so that the person who
-- decides can read the names, the key and the lifetime that they approve. It is public
-- material, written by approval.csr.attached. NULL for a request without one.
ALTER TABLE operation_approval_requests
    ADD COLUMN IF NOT EXISTS subject_csr_pem text;
