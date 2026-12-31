-- S07 contract: only after old writers are drained and every legacy row is explicitly reconciled.
-- FORCE RLS hides rows from the table owner without caller settings; relax it only inside
-- this runner transaction so the owner can see every row, then restore it before commit.
ALTER TABLE memory.memory_events NO FORCE ROW LEVEL SECURITY;
DO $contract$
BEGIN
    IF EXISTS (
        SELECT 1 FROM memory.memory_events
        WHERE payload_source IS NULL OR payload_jcs IS NULL
    ) THEN
        RAISE EXCEPTION 'memory_events has unreconciled legacy rows'
            USING ERRCODE = '55000';
    END IF;
END
$contract$;
ALTER TABLE memory.memory_events FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_events
    ALTER COLUMN payload_source SET NOT NULL,
    ALTER COLUMN payload_jcs SET NOT NULL,
    DROP COLUMN payload_json;
