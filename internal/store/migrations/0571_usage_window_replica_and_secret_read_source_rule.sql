-- SPDX-License-Identifier: BUSL-1.1

-- C0079: each control-plane replica counts the requests it served, so an
-- hour's count for a token is the sum over replicas. The window row gets a
-- replica column here; rows recorded before it keep the empty replica and
-- still count once. 0572 builds the per-replica key without blocking writes
-- and 0573 makes it the primary key. The misuse findings also take a third
-- rule: a token that reads secrets from a client network it has not used
-- before.
ALTER TABLE credential_usage_windows
    ADD COLUMN IF NOT EXISTS replica text NOT NULL DEFAULT '';

-- The wider rule list is added NOT VALID, so no finding is scanned under the
-- DDL lock, then validated under a lock that lets reads and writes continue.
-- Every existing row already satisfies it: the old list is a subset.
ALTER TABLE misuse_findings DROP CONSTRAINT IF EXISTS misuse_findings_rule_check;
ALTER TABLE misuse_findings
    ADD CONSTRAINT misuse_findings_rule_check
    CHECK (rule IN ('new_source_lease', 'secret_read_burst', 'new_source_secret_read')) NOT VALID;
ALTER TABLE misuse_findings VALIDATE CONSTRAINT misuse_findings_rule_check;
