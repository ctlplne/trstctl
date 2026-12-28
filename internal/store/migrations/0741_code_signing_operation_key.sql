-- SPDX-License-Identifier: BUSL-1.1
-- The signatures of one key are listed and counted by their key, without reading every stored
-- answer. The database takes the key from the answer as it is stored, so a writer that knows
-- nothing of the column fills it too: an earlier release beside this one, or a restored snapshot.
-- A row whose answer names no key has none.
ALTER TABLE code_signing_operations ADD COLUMN IF NOT EXISTS key_id text;

CREATE OR REPLACE FUNCTION code_signing_operation_record_key() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    BEGIN
        NEW.key_id := convert_from(NEW.response, 'UTF8')::jsonb ->> 'key_id';
    EXCEPTION WHEN data_exception THEN
        NEW.key_id := NULL;
    END;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS code_signing_operation_record_key ON code_signing_operations;
CREATE TRIGGER code_signing_operation_record_key
BEFORE INSERT OR UPDATE OF response ON code_signing_operations
FOR EACH ROW EXECUTE FUNCTION code_signing_operation_record_key();

DO $$
DECLARE
    scoped uuid;
BEGIN
    FOR scoped IN SELECT DISTINCT tenant_id FROM code_signing_operations
    LOOP
        PERFORM set_config('trstctl.tenant_id', scoped::text, true);
        -- Writing the answer onto itself runs the trigger.
        UPDATE code_signing_operations SET response = response
         WHERE tenant_id = scoped AND status = 'completed' AND mode = 'key';
    END LOOP;
    PERFORM set_config('trstctl.tenant_id', '', true);
END
$$;
