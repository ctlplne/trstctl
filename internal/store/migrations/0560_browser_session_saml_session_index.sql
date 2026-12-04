-- SPDX-License-Identifier: BUSL-1.1

-- M0042: the SAML SessionIndex a browser session was signed in under, as a
-- tenant-scoped digest (the table keeps no raw identifiers). A SAML
-- LogoutRequest that names a SessionIndex then ends only that session. Empty
-- for sessions created before this column and for sign-ins with no
-- SessionIndex, which keep the subject-wide behavior.
ALTER TABLE browser_sessions
    ADD COLUMN IF NOT EXISTS saml_session_index_hash text NOT NULL DEFAULT '';
