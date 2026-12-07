-- Where a tenant API token was minted. 'api' is a token minted through the
-- served API (including a token a person with a tenant credential minted);
-- 'host_cli' is one minted by `trstctl token create` on the deployment host,
-- or by a credential that was itself minted that way. The projection derives
-- the value from the api_token.created event, so a rebuild recovers it. A row
-- projected before this column reads 'api' until it is rebuilt; readers also
-- treat a token whose minter is the fixed host-command actor as host_cli.
ALTER TABLE api_tokens
    ADD COLUMN IF NOT EXISTS origin text NOT NULL DEFAULT 'api';
