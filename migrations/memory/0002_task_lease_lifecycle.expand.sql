-- S01: task lease lifecycle hardening.
--
-- Existing leases created before this migration may violate the new bounds.
-- Impossible acquisitions are failed closed; otherwise the expiry is tightened
-- deterministically to the earliest of the current expiry, task deadline, and
-- acquired_at + 3600 seconds.

UPDATE memory.memory_tasks
SET status = 'failed', lease_owner = NULL, acquired_at = NULL,
    lease_expires_at = NULL, heartbeat_at = NULL,
    finished_at = COALESCE(finished_at, clock_timestamp()),
    result_ref = NULL,
    error_code = COALESCE(error_code, 'lease_deadline_exceeded'),
    updated_at = clock_timestamp()
WHERE lease_owner IS NOT NULL
  AND (acquired_at IS NULL OR lease_expires_at IS NULL OR heartbeat_at IS NULL
       OR deadline_at <= acquired_at OR lease_expires_at <= acquired_at);

UPDATE memory.memory_tasks
SET lease_expires_at = LEAST(lease_expires_at, deadline_at, acquired_at + interval '3600 seconds'),
    heartbeat_at = GREATEST(acquired_at, LEAST(heartbeat_at, lease_expires_at, deadline_at,
                                                acquired_at + interval '3600 seconds')),
    updated_at = clock_timestamp()
WHERE lease_owner IS NOT NULL
  AND (lease_expires_at > deadline_at
       OR lease_expires_at > acquired_at + interval '3600 seconds'
       OR heartbeat_at < acquired_at
       OR heartbeat_at > LEAST(lease_expires_at, deadline_at,
                               acquired_at + interval '3600 seconds'));

CREATE OR REPLACE FUNCTION memory.lease_deadline(
    p_now timestamptz,
    p_lease_seconds jsonb,
    p_deadline timestamptz
)
RETURNS timestamptz
LANGUAGE plpgsql
IMMUTABLE
SET search_path = ''
AS $function$
DECLARE
    v_lease_text text;
    v_lease_seconds integer;
BEGIN
    IF p_now IS NULL OR p_lease_seconds IS NULL OR p_deadline IS NULL THEN
        RAISE EXCEPTION 'lease arguments must not be null' USING ERRCODE = '22023';
    END IF;
    v_lease_text := p_lease_seconds #>> '{}';
    IF pg_catalog.jsonb_typeof(p_lease_seconds) <> 'number'
        OR v_lease_text !~ '^[1-9][0-9]{0,3}$' THEN
        RAISE EXCEPTION 'lease_seconds must be an integer' USING ERRCODE = '22023';
    END IF;
    v_lease_seconds := v_lease_text::integer;
    IF v_lease_seconds < 1 OR v_lease_seconds > 3600 THEN
        RAISE EXCEPTION 'lease_seconds must be between 1 and 3600' USING ERRCODE = '22023';
    END IF;
    IF p_deadline <= p_now THEN
        RAISE EXCEPTION 'task deadline has expired' USING ERRCODE = '22023';
    END IF;
    RETURN LEAST(p_deadline, p_now + make_interval(secs => v_lease_seconds));
END
$function$;

REVOKE ALL ON FUNCTION memory.lease_deadline(timestamptz, jsonb, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION memory.lease_deadline(timestamptz, jsonb, timestamptz) TO memory_app;

ALTER TABLE memory.memory_tasks
    ADD CONSTRAINT memory_tasks_lease_bounds CHECK (
        lease_owner IS NULL
        OR (
            acquired_at < lease_expires_at
            AND lease_expires_at <= deadline_at
            AND heartbeat_at >= acquired_at
            AND heartbeat_at <= lease_expires_at
            AND lease_expires_at <= acquired_at + interval '3600 seconds'
        )
    );
