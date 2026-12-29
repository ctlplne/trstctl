-- Why an approval request ended without a decision, in a short code. "withdrawn_by_requester"
-- says that the person who opened the request took it back; an empty value means the request
-- ended in another way (replaced by a newer request, expired, or its target changed).
ALTER TABLE operation_approval_requests
    ADD COLUMN IF NOT EXISTS ended_reason text NOT NULL DEFAULT '' CHECK (length(ended_reason) <= 100);

-- Who made an API token on the host with the host command, and on which host: the operating
-- system user and host name of the command. The reference lets a privacy erasure of that person
-- find the name, as for the person who minted a token through the API.
ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS made_on_host_by text NOT NULL DEFAULT '' CHECK (length(made_on_host_by) <= 128),
    ADD COLUMN IF NOT EXISTS made_on_host_by_ref char(64) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS made_on_host text NOT NULL DEFAULT '' CHECK (length(made_on_host) <= 255);
