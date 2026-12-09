-- Each issue event is retained. The highest source sequence for a subject
-- supersedes every earlier link, even if projection receives them out of order.
CREATE TABLE administrator_invitations (
    tenant_id uuid NOT NULL,
    invitation_id uuid NOT NULL,
    issuer_ref text NOT NULL CHECK (issuer_ref <> ''),
    subject_ref text NOT NULL CHECK (subject_ref <> '' AND subject_ref <> issuer_ref),
    issuer_member_sequence bigint NOT NULL CHECK (issuer_member_sequence > 0),
    issuer_credential_id text NOT NULL CHECK (issuer_credential_id <> ''),
    policy_disable_id text NOT NULL,
    command_digest bytea NOT NULL CHECK (octet_length(command_digest) = 32),
    code_hash bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    issued_sequence bigint NOT NULL CHECK (issued_sequence > 0),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '1 hour'),
    accepted_sequence bigint CHECK (accepted_sequence > issued_sequence),
    accepted_at timestamptz,
    acceptance_digest bytea CHECK (octet_length(acceptance_digest) = 32),
    PRIMARY KEY (tenant_id, invitation_id),
    UNIQUE (tenant_id, issuer_ref, command_digest),
    CHECK ((accepted_at IS NULL) = (accepted_sequence IS NULL) AND (accepted_at IS NULL) = (acceptance_digest IS NULL)),
    CHECK (accepted_at IS NULL OR (accepted_at >= issued_at AND accepted_at < expires_at))
);
CREATE INDEX administrator_invitations_subject_idx ON administrator_invitations(tenant_id, subject_ref, issued_sequence DESC);
ALTER TABLE administrator_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE administrator_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY administrator_invitations_isolation ON administrator_invitations
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON administrator_invitations TO trstctl_app;

-- Format four identifies a verifier sealed specifically for the accepted
-- invitation. Both the event's identity and the subject enter its seal.
ALTER TABLE local_credentials DROP CONSTRAINT local_credentials_source_check,
    ADD CONSTRAINT local_credentials_source_check CHECK (
        (source_schema = 1 AND hash <> '' AND octet_length(sealed_hash) = 0)
        OR (source_schema = 2 AND hash = '' AND octet_length(sealed_hash) > 0)
        OR (source_schema IN (3,4) AND source_event_id <> '' AND hash = '' AND octet_length(sealed_hash) > 0)
    );
