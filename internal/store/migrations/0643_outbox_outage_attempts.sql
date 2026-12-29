-- SPDX-License-Identifier: BUSL-1.1
-- How many of a command's attempts ended because this installation's own signer or event
-- log did not answer. They count as attempts and not against the retry budget: that budget
-- ends work a receiver keeps refusing, and an outage of ten minutes used it up and ended
-- every certificate request and renewal that waited for the signer as failed.
--
-- online-safe: a column with a constant default is added as catalog metadata only,
-- without rewriting or scanning the table.
ALTER TABLE outbox ADD COLUMN IF NOT EXISTS outage_attempts integer NOT NULL DEFAULT 0;
