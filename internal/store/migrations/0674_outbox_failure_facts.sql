-- Which channels failed, where the installation tried to
-- reach each one and the short code the receiver answered with, as a list with one entry per
-- failed channel. They sit next to the closed failure class and are never an address with its
-- path, a token or an answer body.
ALTER TABLE outbox ADD COLUMN last_error_facts jsonb;
