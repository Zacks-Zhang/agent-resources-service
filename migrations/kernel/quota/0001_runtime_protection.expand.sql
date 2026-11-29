CREATE TABLE kernel_quota.quota_windows (
    tenant_id text COLLATE "C" NOT NULL CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    caller_id text COLLATE "C" NOT NULL CHECK (
        caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    domain text COLLATE "C" NOT NULL CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    window_start timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 31536000),
    limit_units bigint NOT NULL CHECK (limit_units > 0),
    PRIMARY KEY (tenant_id, caller_id, domain, window_start, window_seconds)
);

CREATE TABLE kernel_quota.quota_reservations (
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    request_id uuid NOT NULL,
    units bigint NOT NULL CHECK (units > 0),
    window_start timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 31536000),
    state text COLLATE "C" NOT NULL CHECK (
        state IN ('reserved', 'committed', 'released', 'outcome_unknown')
    ),
    outcome text COLLATE "C" CHECK (
        outcome IS NULL OR outcome IN ('succeeded', 'failed', 'cancelled', 'outcome_unknown')
    ),
    reserved_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    settled_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, request_id),
    UNIQUE (tenant_id, caller_id, request_id, units, domain, window_start, window_seconds),
    FOREIGN KEY (tenant_id, caller_id, domain, window_start, window_seconds)
        REFERENCES kernel_quota.quota_windows (
            tenant_id, caller_id, domain, window_start, window_seconds
        ),
    CHECK (expires_at > reserved_at),
    CHECK ((state = 'reserved') = (settled_at IS NULL)),
    CHECK (
        state IN ('reserved', 'released') AND outcome IS NULL
        OR state IN ('committed', 'outcome_unknown') AND outcome IS NOT NULL
    ),
    CHECK (state <> 'outcome_unknown' OR outcome = 'outcome_unknown')
);

CREATE TABLE kernel_quota.quota_charges (
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    request_id uuid NOT NULL,
    units bigint NOT NULL CHECK (units > 0),
    outcome text COLLATE "C" NOT NULL CHECK (
        outcome IN ('succeeded', 'failed', 'cancelled', 'outcome_unknown')
    ),
    window_start timestamptz NOT NULL,
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 1 AND 31536000),
    charged_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, request_id),
    FOREIGN KEY (tenant_id, caller_id, request_id, units, domain, window_start, window_seconds)
        REFERENCES kernel_quota.quota_reservations (
            tenant_id, caller_id, request_id, units, domain, window_start, window_seconds
        )
);

CREATE INDEX quota_reservations_expiry_idx
    ON kernel_quota.quota_reservations (tenant_id, caller_id, expires_at)
    WHERE state = 'reserved';
CREATE INDEX quota_charges_window_idx
    ON kernel_quota.quota_charges (
        tenant_id, caller_id, domain, window_seconds, window_start
    );
CREATE INDEX quota_windows_partition_latest_idx
    ON kernel_quota.quota_windows (tenant_id, caller_id, domain, window_start DESC);

ALTER TABLE kernel_quota.quota_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_quota.quota_windows FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_quota.quota_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_quota.quota_reservations FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_quota.quota_charges ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_quota.quota_charges FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON kernel_quota.quota_windows USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON kernel_quota.quota_reservations USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON kernel_quota.quota_charges USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);

CREATE FUNCTION kernel_quota.assert_scope(p_tenant_id text, p_caller_id text)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF (current_setting('app.tenant_id', true) COLLATE "C")
            IS DISTINCT FROM (p_tenant_id COLLATE "C")
        OR (current_setting('app.caller_id', true) COLLATE "C")
            IS DISTINCT FROM (p_caller_id COLLATE "C")
        OR nullif(p_tenant_id COLLATE "C", '') IS NULL
        OR nullif(p_caller_id COLLATE "C", '') IS NULL THEN
        RAISE EXCEPTION 'quota caller scope mismatch' USING ERRCODE = 'Q0003';
    END IF;
END
$function$;

CREATE FUNCTION kernel_quota.recover_expired_quota(
    p_tenant_id text, p_caller_id text
) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_count integer;
BEGIN
    PERFORM kernel_quota.assert_scope(p_tenant_id, p_caller_id);
    WITH expired AS (
        UPDATE kernel_quota.quota_reservations
        SET state = 'outcome_unknown',
            outcome = 'outcome_unknown',
            settled_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C"
          AND caller_id = p_caller_id COLLATE "C"
          AND state = 'reserved'
          AND expires_at <= clock_timestamp()
        RETURNING tenant_id, caller_id, domain, request_id, units, window_start,
                  window_seconds
    ), charged AS (
        INSERT INTO kernel_quota.quota_charges (
            tenant_id, caller_id, domain, request_id, units, outcome,
            window_start, window_seconds, charged_at
        )
        SELECT tenant_id, caller_id, domain, request_id, units, 'outcome_unknown',
               window_start, window_seconds, clock_timestamp()
        FROM expired
        ON CONFLICT (tenant_id, caller_id, request_id) DO NOTHING
        RETURNING 1
    )
    SELECT count(*)::integer INTO v_count FROM charged;
    RETURN v_count;
END
$function$;

CREATE FUNCTION kernel_quota.reserve_quota(
    p_tenant_id text,
    p_caller_id text,
    p_domain text,
    p_request_id uuid,
    p_units bigint,
    p_limit_units bigint,
    p_window_seconds integer,
    p_lease_seconds integer
) RETURNS TABLE (
    accepted boolean,
    request_id uuid,
    units bigint,
    state text,
    expires_at timestamptz,
    outcome text
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_existing kernel_quota.quota_reservations%ROWTYPE;
    v_latest_window_start timestamptz;
    v_latest_window_seconds integer;
    v_window_start timestamptz;
    v_limit bigint;
    v_used bigint;
    v_now timestamptz;
BEGIN
    PERFORM kernel_quota.assert_scope(p_tenant_id, p_caller_id);
    IF p_tenant_id !~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        OR p_caller_id !~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        OR p_domain NOT IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
        OR p_units < 1 OR p_limit_units < p_units
        OR p_window_seconds NOT BETWEEN 1 AND 31536000
        OR p_lease_seconds NOT BETWEEN 1 AND 3600 THEN
        RAISE EXCEPTION 'invalid quota command' USING ERRCODE = 'Q0004';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            p_tenant_id || ':' || p_caller_id || ':' || p_request_id::text, 0
        )
    );
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            p_tenant_id || ':' || p_caller_id || ':' || p_domain || ':quota-policy', 0
        )
    );
    PERFORM kernel_quota.recover_expired_quota(p_tenant_id, p_caller_id);
    SELECT reservations.* INTO v_existing
    FROM kernel_quota.quota_reservations AS reservations
    WHERE reservations.tenant_id = p_tenant_id COLLATE "C"
      AND reservations.caller_id = p_caller_id COLLATE "C"
      AND reservations.request_id = p_request_id
    FOR UPDATE;
    IF FOUND THEN
        IF v_existing.domain <> p_domain COLLATE "C"
            OR v_existing.units <> p_units
            OR v_existing.window_seconds <> p_window_seconds THEN
            RAISE EXCEPTION 'quota request conflicts with persisted request'
                USING ERRCODE = 'Q0001';
        END IF;
        IF v_existing.state <> 'reserved' THEN
            RAISE EXCEPTION 'terminal quota request cannot be admitted again'
                USING ERRCODE = 'Q0001';
        END IF;
        RETURN QUERY SELECT true, v_existing.request_id, v_existing.units,
            v_existing.state, v_existing.expires_at, v_existing.outcome;
        RETURN;
    END IF;

    v_now := clock_timestamp();
    v_window_start := to_timestamp(
        floor(extract(epoch FROM v_now) / p_window_seconds) * p_window_seconds
    );
    SELECT windows.window_start, windows.window_seconds
    INTO v_latest_window_start, v_latest_window_seconds
    FROM kernel_quota.quota_windows AS windows
    WHERE windows.tenant_id = p_tenant_id COLLATE "C"
      AND windows.caller_id = p_caller_id COLLATE "C"
      AND windows.domain = p_domain COLLATE "C"
    ORDER BY windows.window_start DESC
    LIMIT 1;
    IF FOUND
        AND v_latest_window_seconds <> p_window_seconds
        AND v_latest_window_start < v_window_start + make_interval(secs => p_window_seconds)
        AND v_latest_window_start + make_interval(secs => v_latest_window_seconds)
            > v_window_start THEN
        RAISE EXCEPTION 'quota window length is already active for this partition'
            USING ERRCODE = 'Q0002';
    END IF;
    INSERT INTO kernel_quota.quota_windows (
        tenant_id, caller_id, domain, window_start, window_seconds, limit_units
    ) VALUES (
        p_tenant_id, p_caller_id, p_domain, v_window_start, p_window_seconds, p_limit_units
    ) ON CONFLICT DO NOTHING;
    SELECT quotas.limit_units INTO v_limit
    FROM kernel_quota.quota_windows AS quotas
    WHERE quotas.tenant_id = p_tenant_id COLLATE "C"
      AND quotas.caller_id = p_caller_id COLLATE "C"
      AND quotas.domain = p_domain COLLATE "C"
      AND quotas.window_start = v_window_start
      AND quotas.window_seconds = p_window_seconds
    FOR UPDATE;
    IF v_limit IS DISTINCT FROM p_limit_units THEN
        RAISE EXCEPTION 'quota policy changed inside a live window'
            USING ERRCODE = 'Q0002';
    END IF;
    SELECT COALESCE(sum(usage.units), 0) INTO v_used
    FROM (
        SELECT charges.units FROM kernel_quota.quota_charges AS charges
        WHERE tenant_id = p_tenant_id COLLATE "C"
          AND caller_id = p_caller_id COLLATE "C"
          AND domain = p_domain COLLATE "C"
          AND window_start = v_window_start
          AND window_seconds = p_window_seconds
        UNION ALL
        SELECT reservations.units FROM kernel_quota.quota_reservations AS reservations
        WHERE tenant_id = p_tenant_id COLLATE "C"
          AND caller_id = p_caller_id COLLATE "C"
          AND domain = p_domain COLLATE "C"
          AND window_start = v_window_start
          AND window_seconds = p_window_seconds
          AND reservations.state = 'reserved'
    ) usage;
    IF v_used > p_limit_units - p_units THEN
        RETURN QUERY SELECT false, NULL::uuid, NULL::bigint, NULL::text,
            NULL::timestamptz, NULL::text;
        RETURN;
    END IF;
    INSERT INTO kernel_quota.quota_reservations (
        tenant_id, caller_id, domain, request_id, units, window_start,
        window_seconds, state, reserved_at, expires_at
    ) VALUES (
        p_tenant_id, p_caller_id, p_domain, p_request_id, p_units, v_window_start,
        p_window_seconds, 'reserved', v_now,
        v_now + make_interval(secs => p_lease_seconds)
    );
    RETURN QUERY SELECT true, p_request_id, p_units, 'reserved'::text,
        v_now + make_interval(secs => p_lease_seconds), NULL::text;
END
$function$;

CREATE FUNCTION kernel_quota.settle_quota(
    p_tenant_id text, p_caller_id text, p_request_id uuid, p_outcome text
) RETURNS TABLE (
    request_id uuid, units bigint, state text, expires_at timestamptz, outcome text
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_row kernel_quota.quota_reservations%ROWTYPE;
BEGIN
    PERFORM kernel_quota.assert_scope(p_tenant_id, p_caller_id);
    IF p_outcome NOT IN ('succeeded', 'failed', 'cancelled', 'outcome_unknown') THEN
        RAISE EXCEPTION 'invalid quota outcome' USING ERRCODE = 'Q0004';
    END IF;
    PERFORM kernel_quota.recover_expired_quota(p_tenant_id, p_caller_id);
    SELECT reservations.* INTO v_row FROM kernel_quota.quota_reservations AS reservations
    WHERE tenant_id = p_tenant_id COLLATE "C"
      AND caller_id = p_caller_id COLLATE "C"
      AND reservations.request_id = p_request_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'quota reservation not found' USING ERRCODE = 'Q0003';
    END IF;
    IF v_row.state = 'outcome_unknown' THEN
        RETURN QUERY SELECT v_row.request_id, v_row.units, v_row.state,
            v_row.expires_at, v_row.outcome;
        RETURN;
    END IF;
    IF v_row.state = 'committed' THEN
        IF v_row.outcome IS DISTINCT FROM p_outcome COLLATE "C" THEN
            RAISE EXCEPTION 'quota outcome conflicts with final charge'
                USING ERRCODE = 'Q0001';
        END IF;
        RETURN QUERY SELECT v_row.request_id, v_row.units, v_row.state,
            v_row.expires_at, v_row.outcome;
        RETURN;
    END IF;
    IF v_row.state <> 'reserved' THEN
        RAISE EXCEPTION 'quota reservation cannot be settled from its current state'
            USING ERRCODE = 'Q0001';
    END IF;
    UPDATE kernel_quota.quota_reservations AS reservations
    SET state = CASE WHEN p_outcome = 'outcome_unknown'
                     THEN 'outcome_unknown' ELSE 'committed' END,
        outcome = p_outcome,
        settled_at = clock_timestamp()
    WHERE tenant_id = p_tenant_id COLLATE "C"
      AND caller_id = p_caller_id COLLATE "C"
      AND reservations.request_id = p_request_id;
    INSERT INTO kernel_quota.quota_charges (
        tenant_id, caller_id, domain, request_id, units, outcome,
        window_start, window_seconds, charged_at
    ) VALUES (
        v_row.tenant_id, v_row.caller_id, v_row.domain, v_row.request_id, v_row.units,
        p_outcome, v_row.window_start, v_row.window_seconds, clock_timestamp()
    );
    SELECT reservations.* INTO v_row FROM kernel_quota.quota_reservations AS reservations
    WHERE tenant_id = p_tenant_id COLLATE "C"
      AND caller_id = p_caller_id COLLATE "C"
      AND reservations.request_id = p_request_id;
    RETURN QUERY SELECT v_row.request_id, v_row.units, v_row.state,
        v_row.expires_at, v_row.outcome;
END
$function$;

CREATE FUNCTION kernel_quota.release_quota(
    p_tenant_id text, p_caller_id text, p_request_id uuid
) RETURNS TABLE (
    request_id uuid, units bigint, state text, expires_at timestamptz, outcome text
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_row kernel_quota.quota_reservations%ROWTYPE;
BEGIN
    PERFORM kernel_quota.assert_scope(p_tenant_id, p_caller_id);
    PERFORM kernel_quota.recover_expired_quota(p_tenant_id, p_caller_id);
    SELECT reservations.* INTO v_row FROM kernel_quota.quota_reservations AS reservations
    WHERE tenant_id = p_tenant_id COLLATE "C"
      AND caller_id = p_caller_id COLLATE "C"
      AND reservations.request_id = p_request_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'quota reservation not found' USING ERRCODE = 'Q0003';
    END IF;
    IF v_row.state = 'released' THEN
        RETURN QUERY SELECT v_row.request_id, v_row.units, v_row.state,
            v_row.expires_at, v_row.outcome;
        RETURN;
    END IF;
    IF v_row.state <> 'reserved' THEN
        RAISE EXCEPTION 'possible external work cannot be released as unused'
            USING ERRCODE = 'Q0001';
    END IF;
    UPDATE kernel_quota.quota_reservations AS reservations
    SET state = 'released', settled_at = clock_timestamp()
    WHERE tenant_id = p_tenant_id COLLATE "C"
      AND caller_id = p_caller_id COLLATE "C"
      AND reservations.request_id = p_request_id;
    SELECT reservations.* INTO v_row FROM kernel_quota.quota_reservations AS reservations
    WHERE tenant_id = p_tenant_id COLLATE "C"
      AND caller_id = p_caller_id COLLATE "C"
      AND reservations.request_id = p_request_id;
    RETURN QUERY SELECT v_row.request_id, v_row.units, v_row.state,
        v_row.expires_at, v_row.outcome;
END
$function$;

REVOKE ALL ON kernel_quota.quota_windows FROM PUBLIC;
REVOKE ALL ON kernel_quota.quota_reservations FROM PUBLIC;
REVOKE ALL ON kernel_quota.quota_charges FROM PUBLIC;
REVOKE ALL ON FUNCTION kernel_quota.assert_scope(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION kernel_quota.recover_expired_quota(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION kernel_quota.reserve_quota(
    text, text, text, uuid, bigint, bigint, integer, integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION kernel_quota.settle_quota(text, text, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION kernel_quota.release_quota(text, text, uuid) FROM PUBLIC;

DO $grant$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kernel_quota_app') THEN
        GRANT USAGE ON SCHEMA kernel_quota TO kernel_quota_app;
        GRANT EXECUTE ON FUNCTION kernel_quota.reserve_quota(
            text, text, text, uuid, bigint, bigint, integer, integer
        ) TO kernel_quota_app;
        GRANT EXECUTE ON FUNCTION kernel_quota.settle_quota(
            text, text, uuid, text
        ) TO kernel_quota_app;
        GRANT EXECUTE ON FUNCTION kernel_quota.release_quota(
            text, text, uuid
        ) TO kernel_quota_app;
    END IF;
END
$grant$;
