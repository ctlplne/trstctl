-- 0319 declared the event-type rule as an unnamed table check over two columns, which PostgreSQL named
-- transit_key_facts_check. 0564 meant to replace that rule so trims and deletes are facts too, but dropped
-- transit_key_facts_event_type_check, a name that never existed, and so only added a second, wider rule beside the
-- first. Every trimmed or deleted fact still failed the first rule and was never recorded. Drop it; 0564's rule stays.
ALTER TABLE transit_key_facts DROP CONSTRAINT IF EXISTS transit_key_facts_check;
