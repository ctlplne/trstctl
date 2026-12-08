-- 0286 allowed a ceremony effect command to name its release event at schema 2 or 3. Schema 4 of
-- dependency.released names the source and revocation events by event ID instead of by their
-- deployment-wide positions (C0543), and a new release ceremony reserves its command at that version.
-- 0286 declared the rule inline on the column, which PostgreSQL named
-- ca_ceremony_effect_commands_event_schema_version_check. Existing rows (2 or 3) stay valid.
ALTER TABLE ca_ceremony_effect_commands
    DROP CONSTRAINT IF EXISTS ca_ceremony_effect_commands_event_schema_version_check;
ALTER TABLE ca_ceremony_effect_commands
    ADD CONSTRAINT ca_ceremony_effect_commands_event_schema_version_check
    CHECK (event_schema_version IN (2, 3, 4));
