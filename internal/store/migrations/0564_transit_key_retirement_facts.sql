-- C0104: transit key trims and deletes are lifecycle facts too. A trim's version is the new oldest retained version
-- (above 1); a delete's is the deleted key's latest version. Like a creation or rotation, each is projected under the
-- random fact ID the transit service saved with the keyring, so the reconcile can tell which ones the log holds.
ALTER TABLE transit_key_facts DROP CONSTRAINT IF EXISTS transit_key_facts_event_type_check;
ALTER TABLE transit_key_facts ADD CONSTRAINT transit_key_facts_event_type_check CHECK (
    (event_type = 'transit.key.created' AND version = 1) OR
    (event_type = 'transit.key.rotated' AND version > 1) OR
    (event_type = 'transit.key.trimmed' AND version > 1) OR
    (event_type = 'transit.key.deleted' AND version > 0)
);
