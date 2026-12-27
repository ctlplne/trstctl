-- What a reviewer reads beside a request, in plain words, where its evidence holds only digests.
-- It is no part of what was approved: the evidence and the digest of a request stay as they were.
ALTER TABLE operation_approval_requests ADD COLUMN IF NOT EXISTS facts jsonb NOT NULL DEFAULT '[]'::jsonb;
