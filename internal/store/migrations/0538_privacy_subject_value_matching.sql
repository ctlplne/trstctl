-- SPDX-License-Identifier: BUSL-1.1

-- Match a subject as a complete identity token in a projected text value.
-- This mirrors the delimiter rule used when privacy events rewrite history.
CREATE FUNCTION privacy_subject_text_match(value text, subject text)
RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT
AS $$
DECLARE
    cursor_pos integer := 1;
    match_pos integer;
    match_end integer;
    candidate integer;
    covered boolean;
BEGIN
    IF subject = '' THEN
        RETURN false;
    END IF;
    LOOP
        match_pos := strpos(substr(value, cursor_pos), subject);
        IF match_pos = 0 THEN
            RETURN false;
        END IF;
        match_pos := cursor_pos + match_pos - 1;
        match_end := match_pos + char_length(subject);
        covered := false;
        FOR candidate IN greatest(1, match_pos - 18)..match_pos LOOP
            IF substr(value, candidate, 7) = 'erased:'
               AND substr(value, candidate + 7, 12) ~ '^[0-9a-f]{12}$'
               AND candidate + 19 >= match_end THEN
                covered := true;
                EXIT;
            END IF;
        END LOOP;
        IF NOT covered
           AND (match_pos = 1 OR substr(value, match_pos - 1, 1) !~ '[[:alnum:]_.@]')
           AND (match_end > char_length(value) OR substr(value, match_end, 1) !~ '[[:alnum:]_.@]') THEN
            RETURN true;
        END IF;
        cursor_pos := match_end;
    END LOOP;
END;
$$;

-- JSON keys and punctuation do not identify a data subject. Inspect string
-- values at every depth, including values inside arrays.
CREATE FUNCTION privacy_subject_json_match(value jsonb, subject text)
RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT
AS $$
    SELECT EXISTS (
        SELECT 1 FROM jsonb_path_query(value, '$.**') AS item(value)
         WHERE jsonb_typeof(item.value) = 'string'
           AND privacy_subject_text_match(item.value #>> '{}', subject)
    );
$$;
