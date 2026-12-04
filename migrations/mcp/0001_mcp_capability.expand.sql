-- ARS MCP capability view control plane v1.
--
-- Caller-scoped tables enforce (tenant_id, caller_id) with RLS; the runtime role
-- is NOSUPERUSER NOBYPASSRLS and sets app.tenant_id / app.caller_id per transaction.
-- Snapshot, mapping, AliasMap, overlay and head rows are immutable facts: no UPDATE
-- or DELETE is issued by the control plane after commit.

CREATE FUNCTION mcp.is_digest(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;

CREATE FUNCTION mcp.configured_setting(p_name text)
RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT CASE
        WHEN pg_catalog.current_setting(p_name, true) = '' THEN NULL
        ELSE pg_catalog.current_setting(p_name, true)
    END;
$function$;

CREATE FUNCTION mcp.caller_scope_matches(p_tenant_id text, p_caller_id text)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT p_tenant_id IS NOT NULL
        AND p_caller_id IS NOT NULL
        AND p_tenant_id = mcp.configured_setting('app.tenant_id')
        AND p_caller_id = mcp.configured_setting('app.caller_id');
$function$;

CREATE TABLE mcp.capability_snapshots (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    snapshot_revision bigint NOT NULL CHECK (snapshot_revision >= 1),
    schema_version text COLLATE "C" NOT NULL,
    snapshot_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(snapshot_digest)),
    alias_map_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(alias_map_digest)),
    source_set_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(source_set_digest)),
    signing_key_id text COLLATE "C" NOT NULL CHECK (signing_key_id <> ''),
    signing_key_revision bigint NOT NULL CHECK (signing_key_revision >= 1),
    view_signature text COLLATE "C" NOT NULL CHECK (view_signature <> ''),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, workspace_id, snapshot_revision)
);

CREATE TABLE mcp.capability_mappings (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    snapshot_revision bigint NOT NULL CHECK (snapshot_revision >= 1),
    mapping_id uuid NOT NULL,
    binding_id text COLLATE "C" NOT NULL CHECK (binding_id <> ''),
    binding_revision text COLLATE "C" NOT NULL CHECK (binding_revision <> ''),
    source_type text COLLATE "C" NOT NULL CHECK (source_type IN ('upstream_server', 'domain_facade')),
    capability_kind text COLLATE "C" NOT NULL CHECK (capability_kind IN (
        'tool', 'resource', 'resource_template', 'prompt', 'extension'
    )),
    public_name text COLLATE "C" NOT NULL CHECK (public_name <> ''),
    original_locator text COLLATE "C" NOT NULL CHECK (original_locator <> ''),
    descriptor_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(descriptor_digest)),
    PRIMARY KEY (tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id),
    UNIQUE (tenant_id, caller_id, workspace_id, snapshot_revision, binding_id, capability_kind, original_locator),
    UNIQUE (tenant_id, caller_id, workspace_id, snapshot_revision, capability_kind, public_name),
    CONSTRAINT capability_mappings_snapshot_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, snapshot_revision
    ) REFERENCES mcp.capability_snapshots (
        tenant_id, caller_id, workspace_id, snapshot_revision
    )
);

CREATE TABLE mcp.alias_map_entries (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    snapshot_revision bigint NOT NULL CHECK (snapshot_revision >= 1),
    mapping_id uuid NOT NULL,
    binding_id text COLLATE "C" NOT NULL CHECK (binding_id <> ''),
    capability_kind text COLLATE "C" NOT NULL CHECK (capability_kind IN (
        'tool', 'resource', 'resource_template', 'prompt', 'extension'
    )),
    original_locator text COLLATE "C" NOT NULL CHECK (original_locator <> ''),
    public_name text COLLATE "C" NOT NULL CHECK (public_name <> ''),
    PRIMARY KEY (tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id),
    UNIQUE (tenant_id, caller_id, workspace_id, snapshot_revision, binding_id, capability_kind, original_locator),
    UNIQUE (tenant_id, caller_id, workspace_id, snapshot_revision, capability_kind, public_name),
    CONSTRAINT alias_map_entries_mapping_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id
    ) REFERENCES mcp.capability_mappings (
        tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id
    )
);

CREATE TABLE mcp.mapping_migrations (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    from_mapping_id uuid NOT NULL,
    to_mapping_id uuid NOT NULL,
    reason text COLLATE "C" NOT NULL CHECK (reason <> ''),
    approval_evidence text COLLATE "C",
    effective_snapshot_revision bigint NOT NULL CHECK (effective_snapshot_revision >= 1),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (
        tenant_id, caller_id, workspace_id, from_mapping_id, to_mapping_id,
        effective_snapshot_revision
    ),
    CONSTRAINT mapping_migrations_target_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, effective_snapshot_revision, to_mapping_id
    ) REFERENCES mcp.capability_mappings (
        tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id
    )
);

CREATE TABLE mcp.route_availability_overlays (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    snapshot_revision bigint NOT NULL CHECK (snapshot_revision >= 1),
    overlay_revision bigint NOT NULL CHECK (overlay_revision >= 1),
    overlay_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(overlay_digest)),
    basis_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(basis_digest)),
    mapping_count integer NOT NULL CHECK (mapping_count >= 0),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision),
    UNIQUE (tenant_id, caller_id, workspace_id, overlay_revision),
    CONSTRAINT route_availability_overlays_snapshot_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, snapshot_revision
    ) REFERENCES mcp.capability_snapshots (
        tenant_id, caller_id, workspace_id, snapshot_revision
    )
);

CREATE TABLE mcp.route_availability_entries (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    snapshot_revision bigint NOT NULL CHECK (snapshot_revision >= 1),
    overlay_revision bigint NOT NULL CHECK (overlay_revision >= 1),
    mapping_id uuid NOT NULL,
    available boolean NOT NULL,
    reason text COLLATE "C" CHECK (reason IN (
        'unbound', 'disabled', 'binding_revision_missing', 'upstream_unavailable',
        'trust_revoked', 'trust_view_stale', 'state_unknown'
    )),
    binding_control_revision bigint NOT NULL CHECK (binding_control_revision >= 0),
    trust_view_revision bigint NOT NULL CHECK (trust_view_revision >= 0),
    health_revision bigint NOT NULL CHECK (health_revision >= 0),
    observed_at timestamptz NOT NULL,
    retry_after timestamptz,
    PRIMARY KEY (tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision, mapping_id),
    CONSTRAINT route_availability_entries_overlay_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision
    ) REFERENCES mcp.route_availability_overlays (
        tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision
    ),
    CONSTRAINT route_availability_entries_mapping_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id
    ) REFERENCES mcp.capability_mappings (
        tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id
    ),
    CONSTRAINT route_availability_entries_reason_shape CHECK (
        available AND reason IS NULL OR NOT available AND reason IS NOT NULL
    )
);

CREATE TABLE mcp.capability_view_heads (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    head_epoch bigint NOT NULL CHECK (head_epoch >= 1),
    snapshot_revision bigint NOT NULL CHECK (snapshot_revision >= 1),
    snapshot_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(snapshot_digest)),
    overlay_revision bigint NOT NULL CHECK (overlay_revision >= 1),
    overlay_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(overlay_digest)),
    basis_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(basis_digest)),
    updated_at timestamptz NOT NULL,
    updated_by text COLLATE "C" NOT NULL CHECK (updated_by <> ''),
    PRIMARY KEY (tenant_id, caller_id, workspace_id),
    CONSTRAINT capability_view_heads_snapshot_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, snapshot_revision
    ) REFERENCES mcp.capability_snapshots (
        tenant_id, caller_id, workspace_id, snapshot_revision
    ),
    CONSTRAINT capability_view_heads_overlay_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision
    ) REFERENCES mcp.route_availability_overlays (
        tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision
    )
);

CREATE TABLE mcp.workspace_binding_configs (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    binding_id text COLLATE "C" NOT NULL CHECK (binding_id <> ''),
    binding_revision text COLLATE "C" NOT NULL CHECK (binding_revision <> ''),
    source_type text COLLATE "C" NOT NULL CHECK (source_type IN ('upstream_server', 'domain_facade')),
    facade_contract_revision text COLLATE "C",
    PRIMARY KEY (tenant_id, caller_id, workspace_id, binding_id),
    CONSTRAINT workspace_binding_facade_shape CHECK (
        source_type = 'domain_facade' AND facade_contract_revision IS NOT NULL
        OR source_type = 'upstream_server' AND facade_contract_revision IS NULL
    )
);

CREATE TABLE mcp.workspace_view_configs (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    exposure_config_revision bigint NOT NULL CHECK (exposure_config_revision >= 0),
    alias_config_revision bigint NOT NULL CHECK (alias_config_revision >= 0),
    PRIMARY KEY (tenant_id, caller_id, workspace_id)
);

CREATE TABLE mcp.signing_keys (
    key_id text COLLATE "C" NOT NULL CHECK (key_id <> ''),
    key_revision bigint NOT NULL CHECK (key_revision >= 1),
    public_key_jwk jsonb NOT NULL CHECK (jsonb_typeof(public_key_jwk) = 'object'),
    state text COLLATE "C" NOT NULL CHECK (state IN ('ACTIVE', 'RETIRING', 'REVOKED')),
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    retire_at timestamptz,
    revocation_id text COLLATE "C",
    revocation_reason text COLLATE "C",
    evidence_ref text COLLATE "C",
    supersedes_revision bigint,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (key_id, key_revision),
    CHECK (not_before < not_after),
    CHECK (state = 'REVOKED' AND revocation_id IS NOT NULL AND revocation_reason IS NOT NULL
        OR state <> 'REVOKED' AND revocation_id IS NULL AND revocation_reason IS NULL)
);

CREATE TABLE mcp.signing_key_events (
    event_id text COLLATE "C" PRIMARY KEY CHECK (event_id <> ''),
    key_id text COLLATE "C" NOT NULL CHECK (key_id <> ''),
    key_revision bigint NOT NULL CHECK (key_revision >= 1),
    state text COLLATE "C" NOT NULL CHECK (state IN ('ACTIVE', 'RETIRING', 'REVOKED')),
    effective_at timestamptz NOT NULL,
    revocation_id text COLLATE "C",
    reason text COLLATE "C" NOT NULL CHECK (reason <> ''),
    evidence_ref text COLLATE "C" NOT NULL CHECK (evidence_ref <> ''),
    payload_hash text COLLATE "C" NOT NULL CHECK (mcp.is_digest(payload_hash)),
    created_at timestamptz NOT NULL,
    UNIQUE (key_id, key_revision),
    CONSTRAINT signing_key_events_key_fk FOREIGN KEY (key_id, key_revision)
        REFERENCES mcp.signing_keys (key_id, key_revision),
    CHECK (state = 'REVOKED' AND revocation_id IS NOT NULL
        OR state <> 'REVOKED' AND revocation_id IS NULL)
);

CREATE TABLE mcp.signing_key_event_cursors (
    consumer_name text COLLATE "C" NOT NULL CHECK (consumer_name <> ''),
    key_id text COLLATE "C" NOT NULL CHECK (key_id <> ''),
    last_revision bigint NOT NULL DEFAULT 0 CHECK (last_revision >= 0),
    last_event_id text COLLATE "C",
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (consumer_name, key_id)
);

CREATE TABLE mcp.refresh_tasks (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    task_id text COLLATE "C" NOT NULL CHECK (task_id <> ''),
    status text COLLATE "C" NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    expected_snapshot_revision bigint CHECK (expected_snapshot_revision >= 0),
    expected_overlay_revision bigint CHECK (expected_overlay_revision >= 0),
    expected_head_epoch bigint CHECK (expected_head_epoch >= 0),
    result_snapshot_revision bigint,
    error_code text COLLATE "C",
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, workspace_id, task_id)
);

-- Snapshot/head publication outbox. Columns and continuity follow
-- kernel.events domain_events semantics; aggregate_seq is continuous per
-- (domain, tenant, caller, workspace) and the row is written in the same
-- transaction as the head CAS.
CREATE TABLE mcp.capability_view_events (
    domain text COLLATE "C" NOT NULL CHECK (domain = 'mcp'),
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
    payload_hash text COLLATE "C" NOT NULL CHECK (mcp.is_digest(payload_hash)),
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT capability_view_event_id_unique UNIQUE (tenant_id, caller_id, event_id)
);

CREATE TABLE mcp.refresh_requests (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    workspace_id text COLLATE "C" NOT NULL CHECK (workspace_id <> ''),
    idempotency_key text COLLATE "C" NOT NULL CHECK (idempotency_key <> ''),
    request_digest text COLLATE "C" NOT NULL CHECK (mcp.is_digest(request_digest)),
    task_id text COLLATE "C" NOT NULL CHECK (task_id <> ''),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, workspace_id, idempotency_key),
    CONSTRAINT refresh_requests_task_fk FOREIGN KEY (
        tenant_id, caller_id, workspace_id, task_id
    ) REFERENCES mcp.refresh_tasks (
        tenant_id, caller_id, workspace_id, task_id
    )
);

ALTER TABLE mcp.capability_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_mappings FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.alias_map_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.alias_map_entries FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.mapping_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.mapping_migrations FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.route_availability_overlays ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.route_availability_overlays FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.route_availability_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.route_availability_entries FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.workspace_binding_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.workspace_binding_configs FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.workspace_view_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.workspace_view_configs FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.refresh_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.refresh_tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.refresh_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.refresh_requests FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_events FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON mcp.capability_snapshots USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.capability_mappings USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.alias_map_entries USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.mapping_migrations USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.route_availability_overlays USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.route_availability_entries USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.capability_view_heads USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.workspace_binding_configs USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.workspace_view_configs USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.refresh_tasks USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.refresh_requests USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.capability_view_events USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);

GRANT USAGE ON SCHEMA mcp TO mcp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA mcp TO mcp_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA mcp TO mcp_app;
