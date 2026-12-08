-- Local sign-in: the administrator's Argon2id hash is sealed under the tenant's
-- key (auth.local.credential.set schema 2), so an audit reader, export, feed,
-- archive or backup never holds a crackable hash. Schema 1 events (a hash in
-- clear, written before this migration) still project into hash; a new write
-- stores hash = '' and the sealed bytes in sealed_hash.
ALTER TABLE local_credentials ADD COLUMN IF NOT EXISTS sealed_hash bytea NOT NULL DEFAULT ''::bytea;

-- Local sign-in backoff is per (account, source network), with a per-account
-- budget shared across networks, so one network's failures cannot lock the
-- administrator out from another. Two new counter scopes carry that.
ALTER TABLE local_signin_attempts DROP CONSTRAINT IF EXISTS local_signin_attempts_scope_check;
ALTER TABLE local_signin_attempts ADD CONSTRAINT local_signin_attempts_scope_check CHECK (scope IN
    ('claim_source', 'claim_global', 'login_source', 'account', 'account_pair', 'account_global',
     'summary_claim', 'summary_login'));

-- A host-issued passphrase reset link (trstctl admin local-signin reset) is a
-- second purpose of the one-time secret record: hash only, one live per purpose.
ALTER TABLE setup_secrets ADD COLUMN IF NOT EXISTS purpose text NOT NULL DEFAULT 'setup'
    CHECK (purpose IN ('setup', 'reset'));
ALTER TABLE setup_secrets ADD COLUMN IF NOT EXISTS subject_ref text NOT NULL DEFAULT '';
DROP INDEX IF EXISTS setup_secrets_one_active;
-- online-safe: setup_secrets holds at most a few rows per tenant (one live secret per purpose), so the SHARE lock is momentary.
CREATE UNIQUE INDEX IF NOT EXISTS setup_secrets_one_active_per_purpose ON setup_secrets (tenant_id, purpose) WHERE status = 'active';
