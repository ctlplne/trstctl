-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- Cases for privileged access. Every table is projected from the pam.case.*
-- events and can be rebuilt. A case never copies a right: who may read a
-- session is asked again at each look.
CREATE TABLE IF NOT EXISTS pam_cases (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, title text NOT NULL, reason text NOT NULL,
    state text NOT NULL CHECK (state IN ('open', 'in_review', 'closed')), revision bigint NOT NULL,
    finding text NOT NULL DEFAULT '', done_text text NOT NULL DEFAULT '', open_items text NOT NULL DEFAULT '',
    review_comment text NOT NULL DEFAULT '', reopen_reason text NOT NULL DEFAULT '',
    reviewed_by text NOT NULL DEFAULT '', reviewed_alone boolean NOT NULL DEFAULT false,
    opened_by text NOT NULL, opened_at timestamptz NOT NULL, closed_at timestamptz,
    PRIMARY KEY (tenant_id, case_id)
);
CREATE TABLE IF NOT EXISTS pam_case_people (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, subject text NOT NULL,
    role text NOT NULL CHECK (role IN ('lead', 'investigator', 'reviewer', 'subject')),
    added_by text NOT NULL, added_at timestamptz NOT NULL, removed_at timestamptz,
    PRIMARY KEY (tenant_id, case_id, subject, role)
);
CREATE TABLE IF NOT EXISTS pam_case_sessions (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, session_id uuid NOT NULL,
    holder text NOT NULL, requester text NOT NULL, linked_by text NOT NULL, linked_at timestamptz NOT NULL,
    unlinked_at timestamptz,
    PRIMARY KEY (tenant_id, case_id, session_id)
);
CREATE TABLE IF NOT EXISTS pam_case_evidence (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, evidence_id uuid NOT NULL, installation_id uuid NOT NULL,
    installation text NOT NULL, session_id text NOT NULL, manifest_sha256 text NOT NULL, gateway_id text NOT NULL,
    started_at timestamptz NOT NULL, sealed_at timestamptz NOT NULL, bytes bigint NOT NULL, chunks integer NOT NULL,
    lines text NOT NULL, lines_truncated boolean NOT NULL, added_by text NOT NULL, added_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, case_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS pam_case_lines (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, line_id uuid NOT NULL, happened_at timestamptz NOT NULL,
    body text NOT NULL, author text NOT NULL, added_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, case_id, line_id)
);
CREATE TABLE IF NOT EXISTS pam_case_notes (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, note_id uuid NOT NULL, body text NOT NULL,
    author text NOT NULL, whole_team boolean NOT NULL, added_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, case_id, note_id)
);
CREATE TABLE IF NOT EXISTS pam_case_note_readers (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, note_id uuid NOT NULL, reader text NOT NULL,
    PRIMARY KEY (tenant_id, case_id, note_id, reader)
);
CREATE TABLE IF NOT EXISTS pam_case_holds (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, session_id uuid NOT NULL,
    state text NOT NULL CHECK (state IN ('held', 'held_by_other', 'released', 'removed', 'no_recording')),
    set_by text NOT NULL, set_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, case_id, session_id)
);
CREATE INDEX IF NOT EXISTS pam_case_holds_session ON pam_case_holds (tenant_id, session_id);
CREATE TABLE IF NOT EXISTS pam_case_looks (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, look_id uuid NOT NULL, who text NOT NULL, what text NOT NULL,
    read_sessions text[] NOT NULL, refused_sessions text[] NOT NULL, at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, case_id, look_id)
);
CREATE INDEX IF NOT EXISTS pam_case_looks_at ON pam_case_looks (tenant_id, case_id, at DESC);
-- A change that is sent again after a stop in the middle is made once.
CREATE TABLE IF NOT EXISTS pam_case_commands (
    tenant_id uuid NOT NULL, case_id uuid NOT NULL, command_id uuid NOT NULL,
    PRIMARY KEY (tenant_id, case_id, command_id)
);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['pam_cases', 'pam_case_people', 'pam_case_sessions', 'pam_case_evidence', 'pam_case_lines',
        'pam_case_notes', 'pam_case_note_readers', 'pam_case_holds', 'pam_case_looks', 'pam_case_commands'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', name || '_isolation', name);
        EXECUTE format('CREATE POLICY %I ON %I USING (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid)', name || '_isolation', name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO trstctl_app', name);
    END LOOP;
END $$;
