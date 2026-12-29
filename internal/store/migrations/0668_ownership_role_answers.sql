-- SPDX-License-Identifier: BUSL-1.1
-- Standing acceptance of a role in an owner record. A person named as the owner or as a backup
-- is asked once; the answer belongs to that person and that role in that owner record. The rows
-- are written only by projecting ownership.role_asked and ownership.role_answered, and the
-- person is held by reference, as the other ownership events hold them.

CREATE TABLE ownership_role_answers (
    tenant_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    role text NOT NULL,
    person_ref text NOT NULL,
    state text NOT NULL DEFAULT 'asked',
    asked_at timestamptz NOT NULL,
    asked_by_ref text NOT NULL DEFAULT '',
    reminded_at timestamptz,
    answered_at timestamptz,
    reason text NOT NULL DEFAULT '',
    last_event_seq bigint NOT NULL,
    PRIMARY KEY (tenant_id, owner_id, role, person_ref),
    CONSTRAINT ownership_role_answers_role CHECK (role IN ('owner', 'backup')),
    CONSTRAINT ownership_role_answers_state CHECK (state IN ('asked', 'accepted', 'declined')),
    CONSTRAINT ownership_role_answers_reason_bounds CHECK (char_length(reason) <= 2000),
    CONSTRAINT ownership_role_answers_person_bounds CHECK (char_length(person_ref) BETWEEN 1 AND 256),
    CONSTRAINT ownership_role_answers_sequence_nonnegative CHECK (last_event_seq >= 0),
    CONSTRAINT ownership_role_answers_owner_fk
        FOREIGN KEY (tenant_id, owner_id) REFERENCES owners (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE ownership_role_answers ENABLE ROW LEVEL SECURITY;
ALTER TABLE ownership_role_answers FORCE ROW LEVEL SECURITY;

CREATE POLICY ownership_role_answers_isolation ON ownership_role_answers
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);

CREATE INDEX ownership_role_answers_person_idx
    ON ownership_role_answers (tenant_id, person_ref, state);

GRANT SELECT, INSERT, UPDATE, DELETE ON ownership_role_answers TO trstctl_app;

COMMENT ON TABLE ownership_role_answers IS
    'Current event-derived answers of the people named in an owner record. ownership.role_asked and ownership.role_answered events keep every request and answer.';
