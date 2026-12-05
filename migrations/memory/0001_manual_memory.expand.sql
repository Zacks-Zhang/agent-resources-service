-- ARS manual memory v1.
--
-- Caller-scoped tables enforce (tenant_id, caller_id) with RLS; the runtime role
-- is NOSUPERUSER NOBYPASSRLS and sets app.tenant_id / app.caller_id per transaction.
-- Items carry an optional user/agent/session scope that can only be narrowed by
-- search filters; episodes, revisions, tasks and export artifacts stay inside the
-- owning caller namespace together with their memory space.

CREATE FUNCTION memory.is_digest(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;

CREATE FUNCTION memory.configured_setting(p_name text)
RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT CASE
        WHEN pg_catalog.current_setting(p_name, true) = '' THEN NULL
        ELSE pg_catalog.current_setting(p_name, true)
    END;
$function$;

CREATE FUNCTION memory.caller_scope_matches(p_tenant_id text, p_caller_id text)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT p_tenant_id IS NOT NULL
        AND p_caller_id IS NOT NULL
        AND p_tenant_id = memory.configured_setting('app.tenant_id')
        AND p_caller_id = memory.configured_setting('app.caller_id');
$function$;

CREATE TABLE memory.memory_spaces (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    status text COLLATE "C" NOT NULL CHECK (status IN ('active', 'forgotten')),
    retention_days integer CHECK (retention_days BETWEEN 1 AND 36500),
    revision bigint NOT NULL CHECK (revision >= 1),
    forgotten_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, space_id),
    CONSTRAINT memory_spaces_forgotten_shape CHECK (
        (status = 'forgotten') = (forgotten_at IS NOT NULL)
    )
);

CREATE TABLE memory.memory_episodes (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    episode_id uuid NOT NULL,
    actor_kind text COLLATE "C" NOT NULL CHECK (actor_kind IN ('user', 'agent', 'system', 'caller')),
    actor_ref text COLLATE "C" NOT NULL CHECK (actor_ref <> ''),
    occurred_at timestamptz NOT NULL,
    observed_at timestamptz NOT NULL,
    source_ref text COLLATE "C" NOT NULL CHECK (source_ref <> ''),
    sensitivity text COLLATE "C" NOT NULL CHECK (sensitivity IN ('normal', 'sensitive')),
    content text COLLATE "C" NOT NULL CHECK (content <> ''),
    content_digest text COLLATE "C" NOT NULL CHECK (memory.is_digest(content_digest)),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, episode_id),
    UNIQUE (tenant_id, caller_id, space_id, episode_id),
    CONSTRAINT memory_episodes_space_fk FOREIGN KEY (tenant_id, caller_id, space_id)
        REFERENCES memory.memory_spaces (tenant_id, caller_id, space_id)
);

CREATE TABLE memory.memory_items (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    item_id uuid NOT NULL,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('semantic', 'episodic', 'preference', 'procedural')),
    content text COLLATE "C" NOT NULL CHECK (content <> ''),
    content_tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, content)) STORED,
    user_issuer text COLLATE "C",
    user_subject text COLLATE "C",
    agent_issuer text COLLATE "C",
    agent_id text COLLATE "C",
    session_issuer text COLLATE "C",
    session_id text COLLATE "C",
    session_epoch text COLLATE "C",
    valid_from timestamptz NOT NULL,
    valid_until timestamptz,
    importance smallint NOT NULL CHECK (importance BETWEEN 0 AND 100),
    status text COLLATE "C" NOT NULL CHECK (status IN ('active', 'invalidated', 'forgotten')),
    current_revision bigint NOT NULL CHECK (current_revision >= 1),
    tombstoned_at timestamptz,
    observed_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, item_id),
    UNIQUE (tenant_id, caller_id, space_id, item_id),
    CONSTRAINT memory_items_space_fk FOREIGN KEY (tenant_id, caller_id, space_id)
        REFERENCES memory.memory_spaces (tenant_id, caller_id, space_id),
    CONSTRAINT memory_items_user_shape CHECK ((user_issuer IS NULL) = (user_subject IS NULL)),
    CONSTRAINT memory_items_agent_shape CHECK ((agent_issuer IS NULL) = (agent_id IS NULL)),
    CONSTRAINT memory_items_session_shape CHECK (
        (session_issuer IS NULL) = (session_id IS NULL)
        AND (session_issuer IS NULL) = (session_epoch IS NULL)
    ),
    CONSTRAINT memory_items_valid_window CHECK (valid_until IS NULL OR valid_until > valid_from),
    CONSTRAINT memory_items_tombstone_shape CHECK (
        (status = 'forgotten') = (tombstoned_at IS NOT NULL)
    )
);

CREATE INDEX memory_items_space_status_idx
    ON memory.memory_items (tenant_id, caller_id, space_id, status);
CREATE INDEX memory_items_content_tsv_gin
    ON memory.memory_items USING gin (content_tsv);

CREATE TABLE memory.memory_provenance (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    item_id uuid NOT NULL,
    provenance_id uuid NOT NULL,
    source_kind text COLLATE "C" NOT NULL CHECK (source_kind IN ('episode', 'document', 'external')),
    source_ref text COLLATE "C" NOT NULL CHECK (source_ref <> ''),
    episode_id uuid,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, provenance_id),
    CONSTRAINT memory_provenance_episode_shape CHECK (
        (source_kind = 'episode') = (episode_id IS NOT NULL)
    ),
    CONSTRAINT memory_provenance_item_fk FOREIGN KEY (tenant_id, caller_id, space_id, item_id)
        REFERENCES memory.memory_items (tenant_id, caller_id, space_id, item_id),
    CONSTRAINT memory_provenance_episode_fk FOREIGN KEY (tenant_id, caller_id, space_id, episode_id)
        REFERENCES memory.memory_episodes (tenant_id, caller_id, space_id, episode_id)
);

CREATE INDEX memory_provenance_item_idx
    ON memory.memory_provenance (tenant_id, caller_id, space_id, item_id);

CREATE TABLE memory.memory_revisions (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    item_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    parent_revision bigint CHECK (parent_revision IS NULL OR parent_revision >= 1),
    change_type text COLLATE "C" NOT NULL CHECK (change_type IN (
        'create', 'update', 'invalidate', 'forget', 'conflict', 'resolve'
    )),
    state text COLLATE "C" NOT NULL CHECK (state IN ('current', 'superseded', 'competing')),
    resolution text COLLATE "C" NOT NULL CHECK (resolution IN ('accepted', 'pending', 'rejected')),
    content text COLLATE "C" NOT NULL CHECK (content <> ''),
    valid_from timestamptz NOT NULL,
    valid_until timestamptz,
    importance smallint NOT NULL CHECK (importance BETWEEN 0 AND 100),
    item_status text COLLATE "C" NOT NULL CHECK (item_status IN ('active', 'invalidated', 'forgotten')),
    reason text COLLATE "C" NOT NULL CHECK (reason <> ''),
    actor_ref text COLLATE "C" NOT NULL CHECK (actor_ref <> ''),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, item_id, revision),
    CONSTRAINT memory_revisions_item_fk FOREIGN KEY (tenant_id, caller_id, space_id, item_id)
        REFERENCES memory.memory_items (tenant_id, caller_id, space_id, item_id),
    CONSTRAINT memory_revisions_resolution_shape CHECK (
        state IN ('current', 'superseded') AND resolution = 'accepted'
        OR state = 'competing'
    ),
    CONSTRAINT memory_revisions_valid_window CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE TABLE memory.memory_tasks (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    task_id uuid NOT NULL,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('forget', 'export')),
    operation text COLLATE "C" NOT NULL CHECK (operation <> ''),
    status text COLLATE "C" NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    request_hash text COLLATE "C" NOT NULL CHECK (memory.is_digest(request_hash)),
    owner_digest text COLLATE "C" NOT NULL CHECK (memory.is_digest(owner_digest)),
    authz_context_hash text COLLATE "C" NOT NULL CHECK (memory.is_digest(authz_context_hash)),
    attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    deadline_at timestamptz NOT NULL,
    lease_owner text COLLATE "C",
    lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    fencing_epoch bigint NOT NULL DEFAULT 0 CHECK (fencing_epoch >= 0),
    acquired_at timestamptz,
    lease_expires_at timestamptz,
    heartbeat_at timestamptz,
    started_at timestamptz,
    finished_at timestamptz,
    external_cleanup text COLLATE "C" NOT NULL CHECK (external_cleanup IN (
        'pending_reconciliation', 'not_required', 'confirmed', 'unconfirmed'
    )),
    result_ref text COLLATE "C",
    error_code text COLLATE "C",
    max_items integer CHECK (max_items IS NULL OR max_items >= 1),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, task_id),
    UNIQUE (tenant_id, caller_id, space_id, task_id),
    CONSTRAINT memory_tasks_space_fk FOREIGN KEY (tenant_id, caller_id, space_id)
        REFERENCES memory.memory_spaces (tenant_id, caller_id, space_id),
    CONSTRAINT memory_tasks_lease_shape CHECK (
        (lease_owner IS NULL) = (acquired_at IS NULL)
        AND (lease_owner IS NULL) = (lease_expires_at IS NULL)
        AND (lease_owner IS NULL) = (heartbeat_at IS NULL)
        AND (status = 'running') = (lease_owner IS NOT NULL)
    ),
    CONSTRAINT memory_tasks_terminal_shape CHECK (
        status NOT IN ('succeeded', 'failed') AND finished_at IS NULL
        OR status = 'succeeded' AND finished_at IS NOT NULL
            AND result_ref IS NOT NULL AND error_code IS NULL
        OR status = 'failed' AND finished_at IS NOT NULL
            AND result_ref IS NULL AND error_code IS NOT NULL
    )
);

CREATE INDEX memory_tasks_space_kind_idx
    ON memory.memory_tasks (tenant_id, caller_id, space_id, kind, created_at);

CREATE TABLE memory.memory_export_artifacts (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    task_id uuid NOT NULL,
    document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
    byte_size integer NOT NULL CHECK (byte_size >= 0),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, task_id),
    CONSTRAINT memory_export_artifacts_task_fk FOREIGN KEY (tenant_id, caller_id, space_id, task_id)
        REFERENCES memory.memory_tasks (tenant_id, caller_id, space_id, task_id)
);

-- Domain state change outbox. Columns and continuity follow kernel.events
-- domain_events semantics; aggregate_seq is continuous per (domain, tenant,
-- caller, aggregate_id) and the row is written in the same transaction as the
-- state change while the caller holds the aggregate row lock.
CREATE TABLE memory.memory_events (
    domain text COLLATE "C" NOT NULL CHECK (domain = 'memory'),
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
    payload_hash text COLLATE "C" NOT NULL CHECK (memory.is_digest(payload_hash)),
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT memory_event_id_unique UNIQUE (tenant_id, caller_id, event_id)
);

CREATE TABLE memory.memory_idempotency (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    operation text COLLATE "C" NOT NULL CHECK (operation <> ''),
    principal_digest text COLLATE "C" NOT NULL CHECK (memory.is_digest(principal_digest)),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    idempotency_key text COLLATE "C" NOT NULL CHECK (idempotency_key <> ''),
    request_hash text COLLATE "C" NOT NULL CHECK (memory.is_digest(request_hash)),
    response_status integer NOT NULL CHECK (response_status BETWEEN 100 AND 599),
    response_body jsonb NOT NULL CHECK (jsonb_typeof(response_body) = 'object'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, operation, principal_digest, idempotency_key)
);

ALTER TABLE memory.memory_spaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_spaces FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_episodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_episodes FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_items FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_provenance ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_provenance FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_revisions FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_export_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_export_artifacts FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_events FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_idempotency FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON memory.memory_spaces USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_episodes USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_items USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_provenance USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_revisions USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_tasks USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_export_artifacts USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_events USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON memory.memory_idempotency USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);

GRANT USAGE ON SCHEMA memory TO memory_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA memory TO memory_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA memory TO memory_app;
