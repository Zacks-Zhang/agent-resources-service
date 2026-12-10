-- ARS model registry v1.
--
-- Caller-scoped tables enforce (tenant_id, caller_id) with RLS; the runtime role
-- is NOSUPERUSER NOBYPASSRLS and sets app.tenant_id / app.caller_id per
-- transaction. Models, endpoints, aliases and route revisions form the
-- caller-private registry. Invocations keep request hashes, the actual route,
-- usage and latency but never request or response bodies. Idempotency rows keep
-- the replayable response bytes inside the caller scope; events follow the
-- kernel.events outbox semantics.

CREATE FUNCTION model.is_digest(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;

CREATE FUNCTION model.configured_setting(p_name text)
RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT CASE
        WHEN pg_catalog.current_setting(p_name, true) = '' THEN NULL
        ELSE pg_catalog.current_setting(p_name, true)
    END;
$function$;

CREATE FUNCTION model.caller_scope_matches(p_tenant_id text, p_caller_id text)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT p_tenant_id IS NOT NULL
        AND p_caller_id IS NOT NULL
        AND p_tenant_id = model.configured_setting('app.tenant_id')
        AND p_caller_id = model.configured_setting('app.caller_id');
$function$;

CREATE TABLE model.models (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    model_id text COLLATE "C" NOT NULL CHECK (model_id <> ''),
    display_name text COLLATE "C" NOT NULL CHECK (display_name <> ''),
    capabilities jsonb NOT NULL CHECK (
        jsonb_typeof(capabilities) = 'object'
        AND capabilities ?& ARRAY[
            'chat', 'tools', 'vision', 'embedding', 'rerank', 'json_schema', 'stream'
        ]
    ),
    max_context_tokens integer NOT NULL CHECK (max_context_tokens >= 1),
    max_output_tokens integer NOT NULL CHECK (max_output_tokens >= 1),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, model_id)
);

CREATE TABLE model.model_endpoints (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    endpoint_id text COLLATE "C" NOT NULL CHECK (endpoint_id <> ''),
    model_id text COLLATE "C" NOT NULL CHECK (model_id <> ''),
    provider_id text COLLATE "C" NOT NULL CHECK (provider_id <> ''),
    provider_model_id text COLLATE "C" NOT NULL CHECK (provider_model_id <> ''),
    base_url text COLLATE "C" NOT NULL CHECK (base_url ~ '^https://'),
    secret_ref text COLLATE "C" NOT NULL CHECK (secret_ref ~ '^env:[A-Za-z_][A-Za-z0-9_]*$'),
    data_region text COLLATE "C" NOT NULL CHECK (data_region <> ''),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, endpoint_id),
    CONSTRAINT model_endpoints_model_fk FOREIGN KEY (tenant_id, caller_id, model_id)
        REFERENCES model.models (tenant_id, caller_id, model_id)
);

CREATE TABLE model.model_aliases (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    alias text COLLATE "C" NOT NULL CHECK (alias <> ''),
    model_id text COLLATE "C" NOT NULL CHECK (model_id <> ''),
    current_revision integer NOT NULL DEFAULT 0 CHECK (current_revision >= 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, alias),
    CONSTRAINT model_aliases_model_fk FOREIGN KEY (tenant_id, caller_id, model_id)
        REFERENCES model.models (tenant_id, caller_id, model_id)
);

-- Every published revision is immutable; alias resolution pins current_revision.
CREATE TABLE model.route_revisions (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    alias text COLLATE "C" NOT NULL CHECK (alias <> ''),
    revision bigint NOT NULL CHECK (revision >= 1),
    model_id text COLLATE "C" NOT NULL CHECK (model_id <> ''),
    candidates jsonb NOT NULL CHECK (
        jsonb_typeof(candidates) = 'array' AND jsonb_array_length(candidates) >= 1
    ),
    policy jsonb NOT NULL CHECK (
        jsonb_typeof(policy) = 'object' AND policy ?& ARRAY['allow_failover', 'data_region']
    ),
    published_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, alias, revision),
    CONSTRAINT route_revisions_alias_fk FOREIGN KEY (tenant_id, caller_id, alias)
        REFERENCES model.model_aliases (tenant_id, caller_id, alias),
    CONSTRAINT route_revisions_model_fk FOREIGN KEY (tenant_id, caller_id, model_id)
        REFERENCES model.models (tenant_id, caller_id, model_id)
);

-- Invocation ledger: hashes, route, usage, latency and finish reason only.
CREATE TABLE model.model_invocations (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    invocation_id uuid NOT NULL,
    operation text COLLATE "C" NOT NULL CHECK (operation <> ''),
    request_hash text COLLATE "C" NOT NULL CHECK (model.is_digest(request_hash)),
    alias text COLLATE "C" NOT NULL CHECK (alias <> ''),
    status text COLLATE "C" NOT NULL CHECK (
        status IN ('prepared', 'succeeded', 'failed', 'outcome_unknown')
    ),
    route_revision bigint CHECK (route_revision IS NULL OR route_revision >= 1),
    endpoint_id text COLLATE "C" CHECK (endpoint_id IS NULL OR endpoint_id <> ''),
    provider_model_id text COLLATE "C" CHECK (provider_model_id IS NULL OR provider_model_id <> ''),
    provider_request_id text COLLATE "C" CHECK (
        provider_request_id IS NULL OR provider_request_id <> ''
    ),
    prompt_tokens integer CHECK (prompt_tokens IS NULL OR prompt_tokens >= 0),
    completion_tokens integer CHECK (completion_tokens IS NULL OR completion_tokens >= 0),
    total_tokens integer CHECK (total_tokens IS NULL OR total_tokens >= 0),
    finish_reason text COLLATE "C" CHECK (
        finish_reason IS NULL OR finish_reason IN ('stop', 'length', 'content_filter')
    ),
    latency_ms integer CHECK (latency_ms IS NULL OR latency_ms >= 0),
    error_code text COLLATE "C" CHECK (error_code IS NULL OR error_code <> ''),
    created_at timestamptz NOT NULL,
    completed_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, invocation_id),
    CONSTRAINT model_invocations_usage_shape CHECK (
        (prompt_tokens IS NULL) = (completion_tokens IS NULL)
        AND (prompt_tokens IS NULL) = (total_tokens IS NULL)
    ),
    CONSTRAINT model_invocations_terminal_shape CHECK (
        (
            status = 'prepared' AND completed_at IS NULL
            AND latency_ms IS NULL AND error_code IS NULL
        )
        OR (
            status = 'succeeded' AND completed_at IS NOT NULL
            AND latency_ms IS NOT NULL AND error_code IS NULL
        )
        OR (
            status IN ('failed', 'outcome_unknown') AND completed_at IS NOT NULL
            AND latency_ms IS NOT NULL AND error_code IS NOT NULL
        )
    )
);

-- Idempotent response copies. in_progress rows lease the key until expires_at;
-- completed rows keep the original status, allow-listed headers and bytes for
-- the retention window ending at expires_at.
CREATE TABLE model.model_idempotency (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    operation text COLLATE "C" NOT NULL CHECK (operation <> ''),
    principal_digest text COLLATE "C" NOT NULL CHECK (model.is_digest(principal_digest)),
    idempotency_key text COLLATE "C" NOT NULL CHECK (
        idempotency_key ~ '^[A-Za-z0-9._:-]{1,255}$'
    ),
    request_hash text COLLATE "C" NOT NULL CHECK (model.is_digest(request_hash)),
    state text COLLATE "C" NOT NULL CHECK (state IN ('in_progress', 'completed')),
    http_status integer CHECK (http_status IS NULL OR http_status BETWEEN 100 AND 599),
    response_headers jsonb CHECK (
        response_headers IS NULL OR jsonb_typeof(response_headers) = 'object'
    ),
    response_body bytea,
    response_digest text COLLATE "C" CHECK (
        response_digest IS NULL OR model.is_digest(response_digest)
    ),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    completed_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, operation, principal_digest, idempotency_key),
    CONSTRAINT model_idempotency_state_shape CHECK (
        (
            state = 'in_progress' AND http_status IS NULL AND response_headers IS NULL
            AND response_body IS NULL AND response_digest IS NULL AND completed_at IS NULL
        )
        OR (
            state = 'completed' AND http_status IS NOT NULL AND response_headers IS NOT NULL
            AND response_body IS NOT NULL AND response_digest IS NOT NULL
            AND completed_at IS NOT NULL
        )
    ),
    CONSTRAINT model_idempotency_expiry_shape CHECK (
        expires_at > created_at AND (completed_at IS NULL OR completed_at <= expires_at)
    )
);

CREATE INDEX model_idempotency_expiry_idx
    ON model.model_idempotency (tenant_id, caller_id, expires_at);

-- Domain state change outbox. Columns and continuity follow kernel.events
-- domain_events semantics; aggregate_seq is continuous per (domain, tenant,
-- caller, aggregate_id) and the row is written in the same transaction as the
-- state change while the caller holds the aggregate lock (alias row lock for
-- route revisions; one request owns each invocation aggregate).
CREATE TABLE model.model_events (
    domain text COLLATE "C" NOT NULL CHECK (domain = 'model'),
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    aggregate_id text COLLATE "C" NOT NULL CHECK (aggregate_id <> ''),
    aggregate_seq bigint NOT NULL CHECK (aggregate_seq >= 1),
    event_id text COLLATE "C" NOT NULL CHECK (event_id <> ''),
    event_type text COLLATE "C" NOT NULL CHECK (event_type <> ''),
    occurred_at timestamptz NOT NULL,
    schema_version text COLLATE "C" NOT NULL,
    trace_id text COLLATE "C" NOT NULL CHECK (trace_id ~ '^[0-9a-f]{32}$'),
    payload_json jsonb NOT NULL CHECK (jsonb_typeof(payload_json) = 'object'),
    payload_hash text COLLATE "C" NOT NULL CHECK (model.is_digest(payload_hash)),
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT model_event_id_unique UNIQUE (tenant_id, caller_id, event_id)
);

ALTER TABLE model.models ENABLE ROW LEVEL SECURITY;
ALTER TABLE model.models FORCE ROW LEVEL SECURITY;
ALTER TABLE model.model_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE model.model_endpoints FORCE ROW LEVEL SECURITY;
ALTER TABLE model.model_aliases ENABLE ROW LEVEL SECURITY;
ALTER TABLE model.model_aliases FORCE ROW LEVEL SECURITY;
ALTER TABLE model.route_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE model.route_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE model.model_invocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE model.model_invocations FORCE ROW LEVEL SECURITY;
ALTER TABLE model.model_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE model.model_idempotency FORCE ROW LEVEL SECURITY;
ALTER TABLE model.model_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE model.model_events FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON model.models USING (
    model.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    model.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON model.model_endpoints USING (
    model.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    model.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON model.model_aliases USING (
    model.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    model.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON model.route_revisions USING (
    model.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    model.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON model.model_invocations USING (
    model.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    model.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON model.model_idempotency USING (
    model.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    model.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON model.model_events USING (
    model.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    model.caller_scope_matches(tenant_id, caller_id)
);

GRANT USAGE ON SCHEMA model TO model_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA model TO model_app;
-- The runner creates _ars_migration_history in this schema before executing this
-- file; the runtime role must neither read nor modify migration history.
REVOKE ALL ON TABLE model._ars_migration_history FROM model_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA model TO model_app;
