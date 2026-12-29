-- People who sign in through an identity provider or a directory have no
-- member record. This read model keeps the last completed sign-in of each, as
-- projected from auth.sso.signin_succeeded, so People and roles can list them
-- and an administrator can end their access.
CREATE TABLE sso_people (
    tenant_id           uuid        NOT NULL,
    subject             text        NOT NULL,
    subject_ref         text        NOT NULL,
    display_name        text        NOT NULL DEFAULT '',
    email               text        NOT NULL DEFAULT '',
    method              text        NOT NULL,
    roles               text[]      NOT NULL DEFAULT '{}',
    roles_from          text        NOT NULL,
    first_signed_in_at  timestamptz NOT NULL,
    last_signed_in_at   timestamptz NOT NULL,
    last_event_sequence bigint      NOT NULL,
    PRIMARY KEY (tenant_id, subject),
    CHECK (roles_from IN ('group_rule', 'member_record'))
);
CREATE INDEX sso_people_recent_idx ON sso_people (tenant_id, last_signed_in_at DESC, subject DESC);
CREATE INDEX sso_people_ref_idx ON sso_people (tenant_id, subject_ref);
ALTER TABLE sso_people ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_people FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_people_isolation ON sso_people
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON sso_people TO trstctl_app;
