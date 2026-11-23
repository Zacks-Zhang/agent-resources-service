CREATE FUNCTION kernel_tasks.is_valid_result_ref(p_result_ref text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_result_ref IS NOT NULL
        AND pg_catalog.length(p_result_ref) BETWEEN 1 AND 1024
        AND (p_result_ref COLLATE "C") = pg_catalog.btrim(
            p_result_ref COLLATE "C",
            E'\u0009\u000A\u000B\u000C\u000D\u001C\u001D\u001E\u001F\u0020\u0085\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000'
        );
$function$;

CREATE FUNCTION kernel_tasks.is_valid_lease_owner(p_owner text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_owner IS NOT NULL
        AND pg_catalog.length(p_owner) BETWEEN 1 AND 255
        AND (p_owner COLLATE "C") = pg_catalog.btrim(
            p_owner COLLATE "C",
            E'\u0009\u000A\u000B\u000C\u000D\u001C\u001D\u001E\u001F\u0020\u0085\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000'
        );
$function$;

CREATE TABLE kernel_tasks.tasks (
    tenant_id text COLLATE "C" NOT NULL CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    caller_id text COLLATE "C" NOT NULL CHECK (
        caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    task_id uuid NOT NULL,
    credential_id text COLLATE "C" NOT NULL CHECK (credential_id <> ''),
    authz_context_hash text COLLATE "C" NOT NULL CHECK (authz_context_hash ~ '^[0-9a-f]{64}$'),
    owner_digest text COLLATE "C" NOT NULL CHECK (owner_digest ~ '^[0-9a-f]{64}$'),
    domain text COLLATE "C" NOT NULL CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    operation text COLLATE "C" NOT NULL CHECK (operation <> '' AND length(operation) <= 128),
    idempotency_key text COLLATE "C" NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{1,255}$'),
    request_hash text COLLATE "C" NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    status text COLLATE "C" NOT NULL DEFAULT 'queued' CHECK (status IN (
        'queued', 'running', 'input_required', 'cancel_requested',
        'succeeded', 'failed', 'cancelled', 'outcome_unknown'
    )),
    attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    lease_owner text COLLATE "C" CHECK (
        lease_owner IS NULL OR kernel_tasks.is_valid_lease_owner(lease_owner)
    ),
    lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    fencing_epoch bigint NOT NULL DEFAULT 0 CHECK (fencing_epoch >= 0),
    acquired_at timestamptz,
    expires_at timestamptz,
    heartbeat_at timestamptz,
    deadline_at timestamptz,
    result_ref text COLLATE "C" CHECK (
        result_ref IS NULL OR kernel_tasks.is_valid_result_ref(result_ref)
    ),
    result_digest text COLLATE "C" CHECK (result_digest IS NULL OR result_digest ~ '^[0-9a-f]{64}$'),
    error_code text COLLATE "C" CHECK (error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    error_digest text COLLATE "C" CHECK (error_digest IS NULL OR error_digest ~ '^[0-9a-f]{64}$'),
    provider_request_id text COLLATE "C",
    resolution_outcome text COLLATE "C" CHECK (resolution_outcome IN ('succeeded', 'failed', 'cancelled')),
    resolution_evidence_digest text COLLATE "C" CHECK (
        resolution_evidence_digest IS NULL OR resolution_evidence_digest ~ '^[0-9a-f]{64}$'
    ),
    resolution_provider_request_id text COLLATE "C",
    resolved_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, task_id),
    CHECK ((lease_owner IS NULL) = (acquired_at IS NULL)),
    CHECK ((lease_owner IS NULL) = (expires_at IS NULL)),
    CHECK ((lease_owner IS NULL) = (heartbeat_at IS NULL)),
    CHECK (status = 'succeeded' AND result_ref IS NOT NULL AND result_digest IS NOT NULL
        AND error_code IS NULL AND error_digest IS NULL
        OR status = 'failed' AND error_code IS NOT NULL AND error_digest IS NOT NULL
        AND result_ref IS NULL AND result_digest IS NULL
        OR status NOT IN ('succeeded', 'failed') AND result_ref IS NULL
        AND result_digest IS NULL AND error_code IS NULL AND error_digest IS NULL),
    CHECK ((resolution_outcome IS NULL) = (resolution_evidence_digest IS NULL)),
    CHECK ((resolution_outcome IS NULL) = (resolved_at IS NULL)),
    CHECK (resolution_outcome IS NULL OR status = 'outcome_unknown')
);

CREATE TABLE kernel_tasks.task_idempotency (
    tenant_id text COLLATE "C" NOT NULL CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    caller_id text COLLATE "C" NOT NULL CHECK (
        caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    credential_id text COLLATE "C" NOT NULL,
    authz_context_hash text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    operation text COLLATE "C" NOT NULL,
    idempotency_key text COLLATE "C" NOT NULL,
    request_hash text COLLATE "C" NOT NULL,
    task_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT task_idempotency_scope_key UNIQUE (
        tenant_id, caller_id, credential_id, authz_context_hash,
        domain, operation, idempotency_key
    ),
    FOREIGN KEY (tenant_id, caller_id, task_id)
        REFERENCES kernel_tasks.tasks (tenant_id, caller_id, task_id)
);

CREATE TABLE kernel_tasks.task_attempts (
    tenant_id text COLLATE "C" NOT NULL CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    caller_id text COLLATE "C" NOT NULL CHECK (
        caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    task_id uuid NOT NULL,
    attempt integer NOT NULL CHECK (attempt > 0),
    request_hash text COLLATE "C" NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    provider_idempotency_key text COLLATE "C" NOT NULL CHECK (length(provider_idempotency_key) <= 255),
    state text COLLATE "C" NOT NULL CHECK (state IN (
        'PREPARED', 'SEND_AUTHORIZED', 'SUCCEEDED', 'FAILED', 'CANCELLED', 'OUTCOME_UNKNOWN'
    )),
    lease_owner text COLLATE "C" NOT NULL CHECK (kernel_tasks.is_valid_lease_owner(lease_owner)),
    lease_epoch bigint NOT NULL CHECK (lease_epoch > 0),
    fencing_epoch bigint NOT NULL CHECK (fencing_epoch > 0),
    provider_request_id text COLLATE "C",
    result_ref text COLLATE "C" CHECK (
        result_ref IS NULL OR kernel_tasks.is_valid_result_ref(result_ref)
    ),
    result_digest text COLLATE "C" CHECK (result_digest IS NULL OR result_digest ~ '^[0-9a-f]{64}$'),
    error_code text COLLATE "C" CHECK (error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    error_digest text COLLATE "C" CHECK (error_digest IS NULL OR error_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    authorized_at timestamptz,
    completed_at timestamptz,
    recovered_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, task_id, attempt),
    UNIQUE (tenant_id, caller_id, provider_idempotency_key),
    FOREIGN KEY (tenant_id, caller_id, task_id)
        REFERENCES kernel_tasks.tasks (tenant_id, caller_id, task_id),
    CHECK (state = 'SUCCEEDED' AND result_ref IS NOT NULL AND result_digest IS NOT NULL
        AND error_code IS NULL AND error_digest IS NULL
        OR state = 'FAILED' AND error_code IS NOT NULL AND error_digest IS NOT NULL
        AND result_ref IS NULL AND result_digest IS NULL
        OR state NOT IN ('SUCCEEDED', 'FAILED') AND result_ref IS NULL
        AND result_digest IS NULL AND error_code IS NULL AND error_digest IS NULL),
    CHECK (state = 'PREPARED' AND authorized_at IS NULL OR state IN ('CANCELLED', 'FAILED')
        OR state IN ('SEND_AUTHORIZED', 'SUCCEEDED', 'OUTCOME_UNKNOWN')
        AND authorized_at IS NOT NULL)
);

CREATE INDEX tasks_acquire_idx ON kernel_tasks.tasks (status, expires_at);

ALTER TABLE kernel_tasks.tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_tasks.tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_tasks.task_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_tasks.task_idempotency FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_tasks.task_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_tasks.task_attempts FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON kernel_tasks.tasks USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON kernel_tasks.task_idempotency USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON kernel_tasks.task_attempts USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);

CREATE FUNCTION kernel_tasks.assert_scope(p_tenant_id text, p_caller_id text)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF (current_setting('app.tenant_id', true) COLLATE "C")
            IS DISTINCT FROM (p_tenant_id COLLATE "C")
        OR (current_setting('app.caller_id', true) COLLATE "C")
            IS DISTINCT FROM (p_caller_id COLLATE "C")
        OR nullif(p_tenant_id COLLATE "C", '') IS NULL
        OR nullif(p_caller_id COLLATE "C", '') IS NULL THEN
        RAISE EXCEPTION 'task caller scope mismatch' USING ERRCODE = 'T0007';
    END IF;
END
$function$;

CREATE FUNCTION kernel_tasks.create_task(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_credential_id text,
    p_authz_context_hash text, p_owner_digest text, p_domain text, p_operation text,
    p_idempotency_key text, p_request_hash text, p_deadline_at timestamptz
) RETURNS SETOF kernel_tasks.tasks LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_task kernel_tasks.tasks%ROWTYPE;
    v_existing uuid;
    v_existing_hash text;
    v_inserted boolean;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    INSERT INTO kernel_tasks.tasks (
        tenant_id, caller_id, task_id, credential_id, authz_context_hash, owner_digest,
        domain, operation, idempotency_key, request_hash, deadline_at
    ) VALUES (
        p_tenant_id, p_caller_id, p_task_id, p_credential_id, p_authz_context_hash,
        p_owner_digest, p_domain, p_operation, p_idempotency_key, p_request_hash, p_deadline_at
    ) ON CONFLICT (tenant_id, caller_id, task_id) DO NOTHING RETURNING * INTO v_task;
    v_inserted := FOUND;
    IF NOT v_inserted THEN
        SELECT task_id, request_hash INTO v_existing, v_existing_hash
            FROM kernel_tasks.task_idempotency
            WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C"
            AND credential_id = p_credential_id COLLATE "C" AND authz_context_hash = p_authz_context_hash COLLATE "C"
            AND domain = p_domain COLLATE "C" AND operation = p_operation COLLATE "C"
            AND idempotency_key = p_idempotency_key COLLATE "C";
        IF NOT FOUND OR v_existing <> p_task_id
            OR (v_existing_hash COLLATE "C") <> (p_request_hash COLLATE "C") THEN
            RAISE EXCEPTION 'task id or idempotency request conflicts with persisted task'
                USING ERRCODE = 'T0002';
        END IF;
        SELECT * INTO v_task FROM kernel_tasks.tasks WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id;
        RETURN NEXT v_task;
        RETURN;
    END IF;
    INSERT INTO kernel_tasks.task_idempotency (
        tenant_id, caller_id, credential_id, authz_context_hash, domain, operation,
        idempotency_key, request_hash, task_id
    ) VALUES (
        p_tenant_id, p_caller_id, p_credential_id, p_authz_context_hash, p_domain,
        p_operation, p_idempotency_key, p_request_hash, p_task_id
    ) ON CONFLICT ON CONSTRAINT task_idempotency_scope_key DO NOTHING
        RETURNING task_id INTO v_existing;
    IF v_existing IS NOT NULL THEN
        RETURN NEXT v_task;
        RETURN;
    END IF;
    DELETE FROM kernel_tasks.tasks WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id;
    SELECT task_id, request_hash INTO v_existing, v_existing_hash
        FROM kernel_tasks.task_idempotency
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C"
        AND credential_id = p_credential_id COLLATE "C" AND authz_context_hash = p_authz_context_hash COLLATE "C"
        AND domain = p_domain COLLATE "C" AND operation = p_operation COLLATE "C"
        AND idempotency_key = p_idempotency_key COLLATE "C";
    IF (v_existing_hash COLLATE "C") <> (p_request_hash COLLATE "C") THEN
        RAISE EXCEPTION 'idempotency key request hash conflict' USING ERRCODE = 'T0002';
    END IF;
    SELECT * INTO v_task FROM kernel_tasks.tasks WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C" AND task_id = v_existing;
    RETURN NEXT v_task;
END
$function$;

CREATE FUNCTION kernel_tasks.acquire_task(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_owner text, p_lease_seconds integer
) RETURNS SETOF kernel_tasks.tasks LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE v_task kernel_tasks.tasks%ROWTYPE;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    IF NOT kernel_tasks.is_valid_lease_owner(p_owner) THEN
        RAISE EXCEPTION 'invalid lease owner' USING ERRCODE = '22023';
    END IF;
    IF p_lease_seconds IS NULL OR p_lease_seconds <= 0 OR p_lease_seconds > 3600 THEN
        RAISE EXCEPTION 'lease seconds out of range' USING ERRCODE = '22023';
    END IF;
    UPDATE kernel_tasks.tasks SET
        status = CASE WHEN status = 'queued' THEN 'running' ELSE status END,
        attempt = attempt + 1, revision = revision + 1, lease_owner = p_owner COLLATE "C",
        lease_epoch = lease_epoch + 1, fencing_epoch = fencing_epoch + 1,
        acquired_at = clock_timestamp(), heartbeat_at = clock_timestamp(),
        expires_at = LEAST(
            clock_timestamp() + make_interval(secs => p_lease_seconds), deadline_at
        ),
        updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND (status = 'queued' OR status IN ('running', 'cancel_requested')
        AND (expires_at IS NULL OR expires_at <= clock_timestamp()))
        AND (deadline_at IS NULL OR deadline_at > clock_timestamp())
        RETURNING * INTO v_task;
    IF FOUND THEN RETURN NEXT v_task; END IF;
END
$function$;

CREATE FUNCTION kernel_tasks.renew_task(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_owner text, p_attempt integer,
    p_lease_epoch bigint, p_fencing_epoch bigint, p_lease_seconds integer
) RETURNS SETOF kernel_tasks.tasks LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE v_task kernel_tasks.tasks%ROWTYPE;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    IF p_lease_seconds IS NULL OR p_lease_seconds <= 0 OR p_lease_seconds > 3600 THEN
        RAISE EXCEPTION 'lease seconds out of range' USING ERRCODE = '22023';
    END IF;
    UPDATE kernel_tasks.tasks SET revision = revision + 1, heartbeat_at = clock_timestamp(),
        expires_at = LEAST(
            clock_timestamp() + make_interval(secs => p_lease_seconds), deadline_at
        ),
        updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND lease_owner = p_owner COLLATE "C" AND attempt = p_attempt AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND expires_at > clock_timestamp()
        AND status IN ('running', 'cancel_requested') RETURNING * INTO v_task;
    IF NOT FOUND THEN RAISE EXCEPTION 'stale task lease' USING ERRCODE = 'T0001'; END IF;
    RETURN NEXT v_task;
END
$function$;

CREATE FUNCTION kernel_tasks.request_cancel(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_expected_revision bigint
) RETURNS SETOF kernel_tasks.tasks LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE v_task kernel_tasks.tasks%ROWTYPE;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    SELECT * INTO v_task FROM kernel_tasks.tasks WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF v_task.revision <> p_expected_revision THEN
        RAISE EXCEPTION 'task revision conflict' USING ERRCODE = 'T0008';
    END IF;
    IF v_task.status IN ('cancel_requested', 'cancelled') THEN RETURN NEXT v_task; RETURN; END IF;
    IF v_task.status IN ('succeeded', 'failed', 'outcome_unknown') THEN
        RAISE EXCEPTION 'terminal task cannot be cancelled' USING ERRCODE = 'T0003';
    END IF;
    UPDATE kernel_tasks.tasks SET
        status = CASE WHEN v_task.status = 'queued' THEN 'cancelled' ELSE 'cancel_requested' END,
        revision = revision + 1, updated_at = clock_timestamp(),
        completed_at = CASE WHEN v_task.status = 'queued' THEN clock_timestamp() ELSE NULL END
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND revision = p_expected_revision RETURNING * INTO v_task;
    RETURN NEXT v_task;
END
$function$;

CREATE FUNCTION kernel_tasks.pending_attempts(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_exclude_attempt integer
) RETURNS SETOF kernel_tasks.task_attempts LANGUAGE sql STABLE SECURITY INVOKER SET search_path = '' AS $function$
    SELECT a.* FROM kernel_tasks.task_attempts AS a
    JOIN kernel_tasks.tasks AS t ON t.tenant_id = a.tenant_id AND t.caller_id = a.caller_id
        AND t.task_id = a.task_id
    WHERE a.tenant_id = p_tenant_id COLLATE "C" AND a.caller_id = p_caller_id COLLATE "C"
        AND a.task_id = p_task_id
        AND (p_exclude_attempt IS NULL OR a.attempt <> p_exclude_attempt)
        AND (
            a.state IN ('PREPARED', 'SEND_AUTHORIZED')
            OR (a.state = 'OUTCOME_UNKNOWN'
                AND (t.status <> 'outcome_unknown' OR t.resolved_at IS NULL))
        )
    ORDER BY a.attempt;
$function$;

CREATE FUNCTION kernel_tasks.prepare_attempt(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_owner text, p_attempt integer,
    p_lease_epoch bigint, p_fencing_epoch bigint
) RETURNS SETOF kernel_tasks.task_attempts LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_task kernel_tasks.tasks%ROWTYPE;
    v_attempt kernel_tasks.task_attempts%ROWTYPE;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    UPDATE kernel_tasks.tasks SET revision = revision + 1, updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND lease_owner = p_owner COLLATE "C" AND attempt = p_attempt AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND expires_at > clock_timestamp() AND status = 'running'
        RETURNING * INTO v_task;
    IF NOT FOUND THEN RAISE EXCEPTION 'stale task lease' USING ERRCODE = 'T0001'; END IF;
    IF EXISTS (SELECT 1 FROM kernel_tasks.pending_attempts(
        p_tenant_id, p_caller_id, p_task_id, p_attempt)) THEN
        RAISE EXCEPTION 'previous attempt requires recovery' USING ERRCODE = 'T0005';
    END IF;
    INSERT INTO kernel_tasks.task_attempts (
        tenant_id, caller_id, task_id, attempt, request_hash, provider_idempotency_key,
        state, lease_owner, lease_epoch, fencing_epoch
    ) VALUES (
        p_tenant_id, p_caller_id, p_task_id, p_attempt, v_task.request_hash,
        'ars:' || p_task_id::text || ':' || p_attempt::text,
        'PREPARED', p_owner, p_lease_epoch, p_fencing_epoch
    ) ON CONFLICT DO NOTHING RETURNING * INTO v_attempt;
    IF NOT FOUND THEN
        SELECT * INTO v_attempt FROM kernel_tasks.task_attempts WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id AND attempt = p_attempt;
        IF v_attempt.state <> 'PREPARED' THEN
            RAISE EXCEPTION 'completed attempt cannot be prepared' USING ERRCODE = 'T0005';
        END IF;
    END IF;
    RETURN NEXT v_attempt;
END
$function$;

CREATE FUNCTION kernel_tasks.authorize_send(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_owner text, p_attempt integer,
    p_lease_epoch bigint, p_fencing_epoch bigint
) RETURNS SETOF kernel_tasks.task_attempts LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_task kernel_tasks.tasks%ROWTYPE;
    v_attempt kernel_tasks.task_attempts%ROWTYPE;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    UPDATE kernel_tasks.tasks SET revision = revision + 1, updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND lease_owner = p_owner COLLATE "C" AND attempt = p_attempt AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND expires_at > clock_timestamp() AND status = 'running'
        RETURNING * INTO v_task;
    IF NOT FOUND THEN RAISE EXCEPTION 'stale task lease' USING ERRCODE = 'T0001'; END IF;
    IF EXISTS (SELECT 1 FROM kernel_tasks.pending_attempts(
        p_tenant_id, p_caller_id, p_task_id, p_attempt)) THEN
        RAISE EXCEPTION 'previous attempt requires recovery' USING ERRCODE = 'T0005';
    END IF;
    UPDATE kernel_tasks.task_attempts SET state = 'SEND_AUTHORIZED', authorized_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND attempt = p_attempt AND lease_owner = p_owner COLLATE "C" AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND state = 'PREPARED' RETURNING * INTO v_attempt;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'only a prepared attempt can authorize send' USING ERRCODE = 'T0005';
    END IF;
    RETURN NEXT v_attempt;
END
$function$;

CREATE FUNCTION kernel_tasks.recover_attempt(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_owner text, p_attempt integer,
    p_lease_epoch bigint, p_fencing_epoch bigint
) RETURNS SETOF kernel_tasks.task_attempts LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_task kernel_tasks.tasks%ROWTYPE;
    v_attempt kernel_tasks.task_attempts%ROWTYPE;
    v_unknown_count integer;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    SELECT * INTO v_task FROM kernel_tasks.tasks
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF v_task.lease_owner IS DISTINCT FROM (p_owner COLLATE "C") OR v_task.attempt <> p_attempt
        OR v_task.lease_epoch <> p_lease_epoch OR v_task.fencing_epoch <> p_fencing_epoch
        OR v_task.expires_at IS NULL OR v_task.expires_at <= clock_timestamp()
        OR v_task.status NOT IN ('running', 'cancel_requested', 'outcome_unknown') THEN
        RAISE EXCEPTION 'stale task lease' USING ERRCODE = 'T0001';
    END IF;

    IF v_task.status = 'outcome_unknown' THEN
        SELECT count(*) INTO v_unknown_count FROM kernel_tasks.task_attempts
            WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C"
            AND task_id = p_task_id AND state = 'OUTCOME_UNKNOWN';
        IF v_unknown_count <> 1 THEN
            RAISE EXCEPTION 'ambiguous unknown attempts require manual reconciliation' USING ERRCODE = 'T0005';
        END IF;
        SELECT * INTO v_attempt FROM kernel_tasks.task_attempts
            WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C"
            AND task_id = p_task_id AND state = 'OUTCOME_UNKNOWN';
        IF v_attempt.attempt >= p_attempt THEN
            RAISE EXCEPTION 'future attempt requires its own lease' USING ERRCODE = 'T0005';
        END IF;
        RETURN NEXT v_attempt;
        RETURN;
    END IF;

    IF EXISTS (SELECT 1 FROM kernel_tasks.task_attempts WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND state = 'OUTCOME_UNKNOWN') THEN
        RAISE EXCEPTION 'unknown attempt outside outcome_unknown state' USING ERRCODE = 'T0005';
    END IF;
    SELECT * INTO v_attempt FROM kernel_tasks.task_attempts
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C"
        AND task_id = p_task_id AND attempt < p_attempt AND state = 'CANCELLED'
        AND recovered_at > v_task.acquired_at
        ORDER BY attempt DESC LIMIT 1;
    IF FOUND THEN
        IF v_attempt.attempt >= p_attempt THEN
            RAISE EXCEPTION 'future attempt requires its own lease' USING ERRCODE = 'T0005';
        END IF;
        RETURN NEXT v_attempt;
        RETURN;
    END IF;
    SELECT * INTO v_attempt FROM kernel_tasks.pending_attempts(
        p_tenant_id, p_caller_id, p_task_id, p_attempt
    ) LIMIT 1;
    IF NOT FOUND THEN RETURN; END IF;
    IF v_attempt.attempt >= p_attempt THEN
        RAISE EXCEPTION 'future attempt requires its own lease' USING ERRCODE = 'T0005';
    END IF;
    IF v_attempt.state NOT IN ('PREPARED', 'SEND_AUTHORIZED') THEN
        RAISE EXCEPTION 'attempt cannot be recovered' USING ERRCODE = 'T0005';
    END IF;
    UPDATE kernel_tasks.tasks SET revision = revision + 1, updated_at = clock_timestamp(),
        status = CASE WHEN v_attempt.state = 'SEND_AUTHORIZED' THEN 'outcome_unknown' ELSE status END,
        completed_at = CASE WHEN v_attempt.state = 'SEND_AUTHORIZED'
            THEN clock_timestamp() ELSE completed_at END
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND lease_owner = p_owner COLLATE "C" AND attempt = p_attempt AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND expires_at > clock_timestamp()
        AND revision = v_task.revision
        AND status IN ('running', 'cancel_requested') RETURNING * INTO v_task;
    IF NOT FOUND THEN RAISE EXCEPTION 'stale task lease' USING ERRCODE = 'T0001'; END IF;
    UPDATE kernel_tasks.task_attempts SET
        state = CASE WHEN state = 'SEND_AUTHORIZED' THEN 'OUTCOME_UNKNOWN' ELSE 'CANCELLED' END,
        recovered_at = clock_timestamp(), completed_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND attempt = v_attempt.attempt AND state = v_attempt.state RETURNING * INTO v_attempt;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attempt changed during recovery' USING ERRCODE = 'T0005';
    END IF;
    RETURN NEXT v_attempt;
END
$function$;

CREATE FUNCTION kernel_tasks.complete_attempt(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_owner text, p_attempt integer,
    p_lease_epoch bigint, p_fencing_epoch bigint, p_status text, p_result_ref text,
    p_result_digest text, p_error_code text, p_error_digest text, p_provider_request_id text
) RETURNS SETOF kernel_tasks.task_attempts LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_task kernel_tasks.tasks%ROWTYPE;
    v_attempt kernel_tasks.task_attempts%ROWTYPE;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    UPDATE kernel_tasks.tasks SET status = p_status, revision = revision + 1,
        result_ref = p_result_ref, result_digest = p_result_digest, error_code = p_error_code,
        error_digest = p_error_digest, provider_request_id = p_provider_request_id,
        updated_at = clock_timestamp(), completed_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND lease_owner = p_owner COLLATE "C" AND attempt = p_attempt AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND expires_at > clock_timestamp()
        AND status IN ('running', 'cancel_requested') RETURNING * INTO v_task;
    IF NOT FOUND THEN RAISE EXCEPTION 'stale task lease' USING ERRCODE = 'T0001'; END IF;
    IF EXISTS (SELECT 1 FROM kernel_tasks.pending_attempts(
        p_tenant_id, p_caller_id, p_task_id, p_attempt)) THEN
        RAISE EXCEPTION 'other attempts require recovery' USING ERRCODE = 'T0005';
    END IF;
    UPDATE kernel_tasks.task_attempts SET state = upper(p_status COLLATE "C"), provider_request_id = p_provider_request_id,
        result_ref = p_result_ref, result_digest = p_result_digest, error_code = p_error_code,
        error_digest = p_error_digest, completed_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND attempt = p_attempt AND lease_owner = p_owner COLLATE "C" AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND (
            (state = 'PREPARED' AND p_status COLLATE "C" IN ('failed', 'cancelled'))
            OR (state = 'SEND_AUTHORIZED' AND p_status COLLATE "C" IN ('succeeded', 'failed'))
        ) RETURNING * INTO v_attempt;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attempt outcome violates its send state' USING ERRCODE = 'T0005';
    END IF;
    RETURN NEXT v_attempt;
END
$function$;

CREATE FUNCTION kernel_tasks.complete_task(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_owner text, p_attempt integer,
    p_lease_epoch bigint, p_fencing_epoch bigint, p_status text, p_result_ref text,
    p_result_digest text, p_error_code text, p_error_digest text, p_provider_request_id text
) RETURNS SETOF kernel_tasks.tasks LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE v_task kernel_tasks.tasks%ROWTYPE;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    IF p_status IS NULL OR p_status COLLATE "C" NOT IN ('succeeded', 'failed', 'cancelled') THEN
        RAISE EXCEPTION 'task outcome must be terminal' USING ERRCODE = 'T0003';
    END IF;
    IF (p_status COLLATE "C" = 'succeeded' AND (NOT kernel_tasks.is_valid_result_ref(p_result_ref)
            OR p_result_digest IS NULL
            OR p_error_code IS NOT NULL OR p_error_digest IS NOT NULL))
        OR (p_status COLLATE "C" = 'failed' AND (p_error_code IS NULL OR p_error_digest IS NULL
            OR p_result_ref IS NOT NULL OR p_result_digest IS NOT NULL))
        OR (p_status COLLATE "C" = 'cancelled' AND (p_result_ref IS NOT NULL OR p_result_digest IS NOT NULL
            OR p_error_code IS NOT NULL OR p_error_digest IS NOT NULL)) THEN
        RAISE EXCEPTION 'task outcome fields are inconsistent' USING ERRCODE = 'T0003';
    END IF;
    UPDATE kernel_tasks.tasks SET status = p_status, revision = revision + 1,
        result_ref = p_result_ref, result_digest = p_result_digest, error_code = p_error_code,
        error_digest = p_error_digest, provider_request_id = p_provider_request_id,
        updated_at = clock_timestamp(), completed_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND lease_owner = p_owner COLLATE "C" AND attempt = p_attempt AND lease_epoch = p_lease_epoch
        AND fencing_epoch = p_fencing_epoch AND expires_at > clock_timestamp()
        AND status IN ('running', 'cancel_requested') RETURNING * INTO v_task;
    IF NOT FOUND THEN RAISE EXCEPTION 'stale task lease' USING ERRCODE = 'T0001'; END IF;
    IF EXISTS (SELECT 1 FROM kernel_tasks.pending_attempts(
        p_tenant_id, p_caller_id, p_task_id, NULL)) THEN
        RAISE EXCEPTION 'unrecovered attempt blocks direct completion' USING ERRCODE = 'T0005';
    END IF;
    RETURN NEXT v_task;
END
$function$;

CREATE FUNCTION kernel_tasks.resolve_unknown(
    p_tenant_id text, p_caller_id text, p_task_id uuid, p_outcome text,
    p_evidence_digest text, p_provider_request_id text
) RETURNS SETOF kernel_tasks.tasks LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_task kernel_tasks.tasks%ROWTYPE;
    v_attempt kernel_tasks.task_attempts%ROWTYPE;
    v_unknown_count integer;
BEGIN
    PERFORM kernel_tasks.assert_scope(p_tenant_id, p_caller_id);
    SELECT * INTO v_task FROM kernel_tasks.tasks WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF v_task.status <> 'outcome_unknown' THEN
        RAISE EXCEPTION 'only outcome_unknown can be resolved' USING ERRCODE = 'T0003';
    END IF;
    SELECT count(*) INTO v_unknown_count FROM kernel_tasks.task_attempts
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C"
        AND task_id = p_task_id AND state = 'OUTCOME_UNKNOWN';
    IF v_unknown_count <> 1 THEN
        RAISE EXCEPTION 'ambiguous unknown attempts require manual reconciliation' USING ERRCODE = 'T0005';
    END IF;
    SELECT * INTO v_attempt FROM kernel_tasks.task_attempts
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C"
        AND task_id = p_task_id AND state = 'OUTCOME_UNKNOWN';
    IF EXISTS (SELECT 1 FROM kernel_tasks.pending_attempts(
        p_tenant_id, p_caller_id, p_task_id, v_attempt.attempt
    ) AS pending WHERE pending.attempt < v_attempt.attempt) THEN
        RAISE EXCEPTION 'earlier attempt requires recovery before resolution' USING ERRCODE = 'T0005';
    END IF;
    IF v_task.resolution_outcome IS NOT NULL THEN
        IF v_task.resolution_outcome = (p_outcome COLLATE "C")
            AND v_task.resolution_evidence_digest = (p_evidence_digest COLLATE "C")
            AND v_task.resolution_provider_request_id
                IS NOT DISTINCT FROM (p_provider_request_id COLLATE "C") THEN
            RETURN NEXT v_task;
            RETURN;
        END IF;
        RAISE EXCEPTION 'resolution evidence is already persisted' USING ERRCODE = 'T0006';
    END IF;
    UPDATE kernel_tasks.tasks SET resolution_outcome = p_outcome,
        resolution_evidence_digest = p_evidence_digest,
        resolution_provider_request_id = p_provider_request_id,
        resolved_at = clock_timestamp(), revision = revision + 1, updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C" AND caller_id = p_caller_id COLLATE "C" AND task_id = p_task_id
        AND status = 'outcome_unknown' AND resolution_outcome IS NULL RETURNING * INTO v_task;
    RETURN NEXT v_task;
END
$function$;

ALTER TABLE kernel_tasks._ars_migration_history
    ALTER COLUMN phase TYPE text COLLATE "C",
    ALTER COLUMN revision TYPE text COLLATE "C",
    ALTER COLUMN checksum TYPE text COLLATE "C",
    ALTER COLUMN file_name TYPE text COLLATE "C";

GRANT USAGE ON SCHEMA kernel_tasks TO kernel_app;
GRANT SELECT ON kernel_tasks.tasks, kernel_tasks.task_idempotency, kernel_tasks.task_attempts TO kernel_app;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA kernel_tasks FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kernel_tasks.create_task(text, text, uuid, text, text, text, text, text, text, text, timestamptz) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.acquire_task(text, text, uuid, text, integer) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.pending_attempts(text, text, uuid, integer) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.renew_task(text, text, uuid, text, integer, bigint, bigint, integer) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.request_cancel(text, text, uuid, bigint) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.prepare_attempt(text, text, uuid, text, integer, bigint, bigint) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.authorize_send(text, text, uuid, text, integer, bigint, bigint) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.recover_attempt(text, text, uuid, text, integer, bigint, bigint) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.complete_attempt(text, text, uuid, text, integer, bigint, bigint, text, text, text, text, text, text) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.complete_task(text, text, uuid, text, integer, bigint, bigint, text, text, text, text, text, text) TO kernel_app;
GRANT EXECUTE ON FUNCTION kernel_tasks.resolve_unknown(text, text, uuid, text, text, text) TO kernel_app;
