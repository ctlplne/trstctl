-- C0294: for Slack and Teams the incoming-webhook URL is the credential. The
-- read model keeps a redacted endpoint_url (scheme and host only) and the full
-- URL sealed under the tenant key. Rows projected before this migration keep
-- their clear endpoint_url and an empty sealed value.
ALTER TABLE notification_channels
    ADD COLUMN IF NOT EXISTS endpoint_url_sealed bytea NOT NULL DEFAULT ''::bytea;
