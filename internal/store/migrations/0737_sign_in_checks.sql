-- Asking the sign-in's source again. What an organization decided is projected from tenant.sign_in_checks.set events;
-- a tenant without a row asks every 15 minutes and lets a session go on for an hour without an answer.
CREATE TABLE IF NOT EXISTS tenant_sign_in_checks (
    tenant_id        uuid        PRIMARY KEY,
    interval_seconds bigint      NOT NULL CHECK (interval_seconds > 0),
    silence_seconds  bigint      NOT NULL CHECK (silence_seconds >= 0),
    set_by           text        NOT NULL DEFAULT '',
    set_at           timestamptz NOT NULL
);
ALTER TABLE tenant_sign_in_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_sign_in_checks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_sign_in_checks_isolation ON tenant_sign_in_checks;
CREATE POLICY tenant_sign_in_checks_isolation ON tenant_sign_in_checks
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_sign_in_checks TO trstctl_app;

-- What one open session needs to ask again. It is operational state beside browser_sessions, never an event: sealed
-- holds the provider's token under the tenant's key, and the row leaves with its session.
CREATE TABLE IF NOT EXISTS sign_in_tokens (
    tenant_id       uuid        NOT NULL,
    session_hash    text        NOT NULL,
    subject_ref     text        NOT NULL,
    method          text        NOT NULL,
    origin          text        NOT NULL,
    way             text        NOT NULL,
    sealed          bytea       NOT NULL,
    roles           text[]      NOT NULL DEFAULT '{}',
    groups_followed boolean     NOT NULL DEFAULT false,
    answered_at     timestamptz NOT NULL,
    silent_since    timestamptz,
    next_ask_at     timestamptz NOT NULL,
    expires_at      timestamptz,
    claim_id        text        NOT NULL DEFAULT '',
    claimed_until   timestamptz NOT NULL DEFAULT 'epoch',
    PRIMARY KEY (tenant_id, session_hash)
);
CREATE INDEX IF NOT EXISTS sign_in_tokens_due_idx ON sign_in_tokens (next_ask_at);
ALTER TABLE sign_in_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE sign_in_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sign_in_tokens_isolation ON sign_in_tokens;
CREATE POLICY sign_in_tokens_isolation ON sign_in_tokens
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_in_tokens TO trstctl_app;

-- When a person's source was asked last and what it said. It outlives the session, so the page of people can show it.
CREATE TABLE IF NOT EXISTS sign_in_answers (
    tenant_id   uuid        NOT NULL,
    subject_ref text        NOT NULL,
    method      text        NOT NULL,
    way         text        NOT NULL,
    answer      text        NOT NULL,
    detail      text        NOT NULL DEFAULT '' CHECK (length(detail) <= 500),
    asked_at    timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, subject_ref)
);
ALTER TABLE sign_in_answers ENABLE ROW LEVEL SECURITY;
ALTER TABLE sign_in_answers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sign_in_answers_isolation ON sign_in_answers;
CREATE POLICY sign_in_answers_isolation ON sign_in_answers
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON sign_in_answers TO trstctl_app;

-- When the source last refused the person. Their own keys rest until a later sign-in.
ALTER TABLE sso_people ADD COLUMN IF NOT EXISTS provider_refused_at timestamptz;
