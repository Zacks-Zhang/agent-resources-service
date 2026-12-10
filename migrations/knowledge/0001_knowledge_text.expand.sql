-- ARS knowledge text v1 (D03).
--
-- Caller-scoped tables enforce (tenant_id, caller_id) with RLS; the runtime role
-- knowledge_app is NOSUPERUSER NOBYPASSRLS and sets app.tenant_id / app.caller_id
-- per transaction. Document versions carry the actor ACL dimensions derived from
-- the verified ActorContext; retrieval pushes the narrowed ACL into SQL before
-- ranking. Chunks are idempotent on (version_id, index_revision, chunk_digest).

CREATE FUNCTION knowledge.is_digest(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;

CREATE FUNCTION knowledge.configured_setting(p_name text)
RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT CASE
        WHEN pg_catalog.current_setting(p_name, true) = '' THEN NULL
        ELSE pg_catalog.current_setting(p_name, true)
    END;
$function$;

CREATE FUNCTION knowledge.caller_scope_matches(p_tenant_id text, p_caller_id text)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT p_tenant_id IS NOT NULL
        AND p_caller_id IS NOT NULL
        AND p_tenant_id = knowledge.configured_setting('app.tenant_id')
        AND p_caller_id = knowledge.configured_setting('app.caller_id');
$function$;

CREATE TABLE knowledge.knowledge_bases (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    kb_id uuid NOT NULL,
    name text COLLATE "C" NOT NULL CHECK (name <> ''),
    provider_id text COLLATE "C" NOT NULL CHECK (provider_id = 'builtin-knowledge'),
    provider_revision text COLLATE "C" NOT NULL CHECK (provider_revision = '1.0.0'),
    retrieval_mode text COLLATE "C" NOT NULL CHECK (retrieval_mode = 'fulltext'),
    default_top_k smallint NOT NULL CHECK (default_top_k BETWEEN 1 AND 100),
    target_index_revision bigint NOT NULL CHECK (target_index_revision >= 1),
    published_index_revision bigint CHECK (published_index_revision IS NULL OR published_index_revision >= 1),
    status text COLLATE "C" NOT NULL CHECK (status IN ('active', 'deleted')),
    revision bigint NOT NULL CHECK (revision >= 1),
    cleanup_status text COLLATE "C" NOT NULL CHECK (cleanup_status IN (
        'not_required', 'pending', 'confirmed', 'reconcile_required'
    )),
    tombstoned_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, kb_id),
    CONSTRAINT knowledge_bases_tombstone_shape CHECK (
        (status = 'deleted') = (tombstoned_at IS NOT NULL)
    ),
    CONSTRAINT knowledge_bases_cleanup_shape CHECK (
        (status = 'active') = (cleanup_status = 'not_required')
    ),
    CONSTRAINT knowledge_bases_published_bounds CHECK (
        published_index_revision IS NULL OR published_index_revision <= target_index_revision
    )
);

CREATE TABLE knowledge.index_revisions (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    kb_id uuid NOT NULL,
    index_revision bigint NOT NULL CHECK (index_revision >= 1),
    config jsonb NOT NULL CHECK (jsonb_typeof(config) = 'object'),
    config_digest text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(config_digest)),
    status text COLLATE "C" NOT NULL CHECK (status IN ('building', 'published', 'superseded')),
    created_at timestamptz NOT NULL,
    published_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, kb_id, index_revision),
    CONSTRAINT knowledge_index_revisions_kb_fk FOREIGN KEY (tenant_id, caller_id, kb_id)
        REFERENCES knowledge.knowledge_bases (tenant_id, caller_id, kb_id),
    CONSTRAINT knowledge_index_revisions_published_shape CHECK (
        (status = 'published') = (published_at IS NOT NULL)
    )
);

CREATE TABLE knowledge.documents (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    kb_id uuid NOT NULL,
    document_id uuid NOT NULL,
    title text COLLATE "C" NOT NULL CHECK (title <> ''),
    source_kind text COLLATE "C" NOT NULL CHECK (source_kind IN ('text', 'upload')),
    current_version bigint CHECK (current_version IS NULL OR current_version >= 1),
    status text COLLATE "C" NOT NULL CHECK (status IN ('active', 'deleted')),
    revision bigint NOT NULL CHECK (revision >= 1),
    cleanup_status text COLLATE "C" NOT NULL CHECK (cleanup_status IN (
        'not_required', 'pending', 'confirmed', 'reconcile_required'
    )),
    tombstoned_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, document_id),
    UNIQUE (tenant_id, caller_id, kb_id, document_id),
    CONSTRAINT knowledge_documents_kb_fk FOREIGN KEY (tenant_id, caller_id, kb_id)
        REFERENCES knowledge.knowledge_bases (tenant_id, caller_id, kb_id),
    CONSTRAINT knowledge_documents_tombstone_shape CHECK (
        (status = 'deleted') = (tombstoned_at IS NOT NULL)
    ),
    CONSTRAINT knowledge_documents_cleanup_shape CHECK (
        (status = 'active') = (cleanup_status = 'not_required')
    )
);

CREATE INDEX knowledge_documents_kb_idx
    ON knowledge.documents (tenant_id, caller_id, kb_id, document_id);

CREATE TABLE knowledge.document_versions (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    kb_id uuid NOT NULL,
    document_id uuid NOT NULL,
    version_id uuid NOT NULL,
    version bigint NOT NULL CHECK (version >= 1),
    content_digest text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(content_digest)),
    mime_type text COLLATE "C" NOT NULL CHECK (mime_type IN ('text/plain', 'text/markdown')),
    byte_size integer NOT NULL CHECK (byte_size >= 1),
    object_key text COLLATE "C" NOT NULL CHECK (object_key <> ''),
    acl_user_issuer text COLLATE "C",
    acl_user_subject text COLLATE "C",
    acl_agent_issuer text COLLATE "C",
    acl_agent_id text COLLATE "C",
    acl_session_issuer text COLLATE "C",
    acl_session_id text COLLATE "C",
    acl_session_epoch text COLLATE "C",
    parse_status text COLLATE "C" NOT NULL CHECK (parse_status IN ('pending', 'parsed', 'failed')),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, version_id),
    UNIQUE (tenant_id, caller_id, document_id, version),
    UNIQUE (tenant_id, caller_id, kb_id, document_id, version_id),
    CONSTRAINT knowledge_document_versions_document_fk FOREIGN KEY (tenant_id, caller_id, kb_id, document_id)
        REFERENCES knowledge.documents (tenant_id, caller_id, kb_id, document_id),
    CONSTRAINT knowledge_document_versions_user_shape CHECK (
        (acl_user_issuer IS NULL) = (acl_user_subject IS NULL)
    ),
    CONSTRAINT knowledge_document_versions_agent_shape CHECK (
        (acl_agent_issuer IS NULL) = (acl_agent_id IS NULL)
    ),
    CONSTRAINT knowledge_document_versions_session_shape CHECK (
        (acl_session_issuer IS NULL) = (acl_session_id IS NULL)
        AND (acl_session_issuer IS NULL) = (acl_session_epoch IS NULL)
    )
);

CREATE TABLE knowledge.chunks (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    kb_id uuid NOT NULL,
    document_id uuid NOT NULL,
    version_id uuid NOT NULL,
    index_revision bigint NOT NULL CHECK (index_revision >= 1),
    chunk_id uuid NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    content text COLLATE "C" NOT NULL CHECK (content <> ''),
    content_tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, content)) STORED,
    structure_path text COLLATE "C" NOT NULL,
    start_offset integer NOT NULL CHECK (start_offset >= 0),
    end_offset integer NOT NULL CHECK (end_offset > start_offset),
    token_count integer NOT NULL CHECK (token_count >= 0),
    chunk_digest text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(chunk_digest)),
    embedding_model text COLLATE "C",
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, chunk_id),
    UNIQUE (tenant_id, caller_id, version_id, index_revision, chunk_digest),
    CONSTRAINT knowledge_chunks_version_fk FOREIGN KEY (
        tenant_id, caller_id, kb_id, document_id, version_id
    ) REFERENCES knowledge.document_versions (
        tenant_id, caller_id, kb_id, document_id, version_id
    ),
    CONSTRAINT knowledge_chunks_embedding_shape CHECK (embedding_model IS NULL)
);

CREATE INDEX knowledge_chunks_content_tsv_gin
    ON knowledge.chunks USING gin (content_tsv);
CREATE INDEX knowledge_chunks_revision_idx
    ON knowledge.chunks (tenant_id, caller_id, kb_id, index_revision, document_id, ordinal);

CREATE TABLE knowledge.upload_sessions (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    kb_id uuid NOT NULL,
    document_id uuid NOT NULL,
    version_id uuid NOT NULL,
    upload_session_id uuid NOT NULL,
    title text COLLATE "C" NOT NULL CHECK (title <> ''),
    mime_type text COLLATE "C" NOT NULL CHECK (mime_type IN ('text/plain', 'text/markdown')),
    declared_byte_size integer NOT NULL CHECK (declared_byte_size >= 1),
    declared_digest text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(declared_digest)),
    object_key text COLLATE "C" NOT NULL CHECK (object_key <> ''),
    status text COLLATE "C" NOT NULL CHECK (status IN ('open', 'completed', 'cancelled')),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, upload_session_id),
    CONSTRAINT knowledge_upload_sessions_kb_fk FOREIGN KEY (tenant_id, caller_id, kb_id)
        REFERENCES knowledge.knowledge_bases (tenant_id, caller_id, kb_id),
    CONSTRAINT knowledge_upload_sessions_expiry CHECK (expires_at > created_at)
);

CREATE TABLE knowledge.knowledge_tasks (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    kb_id uuid NOT NULL,
    task_id uuid NOT NULL,
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('ingest', 'cleanup')),
    document_ids uuid[] NOT NULL CHECK (cardinality(document_ids) >= 1),
    index_revision bigint CHECK (index_revision IS NULL OR index_revision >= 1),
    status text COLLATE "C" NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    request_hash text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(request_hash)),
    owner_digest text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(owner_digest)),
    authz_context_hash text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(authz_context_hash)),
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
    progress jsonb NOT NULL CHECK (jsonb_typeof(progress) = 'object'),
    result_ref text COLLATE "C",
    error_code text COLLATE "C",
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, task_id),
    CONSTRAINT knowledge_tasks_kb_fk FOREIGN KEY (tenant_id, caller_id, kb_id)
        REFERENCES knowledge.knowledge_bases (tenant_id, caller_id, kb_id),
    CONSTRAINT knowledge_tasks_kind_shape CHECK (
        kind = 'ingest' AND cardinality(document_ids) = 1 AND index_revision IS NOT NULL
        OR kind = 'cleanup' AND index_revision IS NULL
    ),
    CONSTRAINT knowledge_tasks_lease_shape CHECK (
        (lease_owner IS NULL) = (acquired_at IS NULL)
        AND (lease_owner IS NULL) = (lease_expires_at IS NULL)
        AND (lease_owner IS NULL) = (heartbeat_at IS NULL)
        AND (status = 'running') = (lease_owner IS NOT NULL)
    ),
    CONSTRAINT knowledge_tasks_terminal_shape CHECK (
        status NOT IN ('succeeded', 'failed') AND finished_at IS NULL
        OR status = 'succeeded' AND finished_at IS NOT NULL
            AND result_ref IS NOT NULL AND error_code IS NULL
        OR status = 'failed' AND finished_at IS NOT NULL
            AND result_ref IS NULL AND error_code IS NOT NULL
    )
);

CREATE INDEX knowledge_tasks_kb_status_idx
    ON knowledge.knowledge_tasks (tenant_id, caller_id, kb_id, kind, status, created_at);

CREATE TABLE knowledge.retrieval_records (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    record_id uuid NOT NULL,
    query_digest text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(query_digest)),
    query_length integer NOT NULL CHECK (query_length >= 1),
    kb_ids uuid[] NOT NULL CHECK (cardinality(kb_ids) >= 1),
    index_revisions jsonb NOT NULL CHECK (jsonb_typeof(index_revisions) = 'object'),
    filter jsonb NOT NULL CHECK (jsonb_typeof(filter) = 'object'),
    top_k smallint NOT NULL CHECK (top_k BETWEEN 1 AND 100),
    score_threshold double precision NOT NULL CHECK (score_threshold BETWEEN 0 AND 1),
    retrieval_mode text COLLATE "C" NOT NULL CHECK (retrieval_mode = 'fulltext'),
    score_kind text COLLATE "C" NOT NULL CHECK (score_kind = 'ts_rank_cd'),
    hits jsonb NOT NULL CHECK (jsonb_typeof(hits) = 'array'),
    provider_id text COLLATE "C" NOT NULL CHECK (provider_id = 'builtin-knowledge'),
    diagnostics jsonb NOT NULL CHECK (jsonb_typeof(diagnostics) = 'object'),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, record_id)
);

-- Domain state change outbox. Columns and continuity follow kernel.events
-- domain_events semantics; aggregate_seq is continuous per (domain, tenant,
-- caller, aggregate_id) and the row is written in the same transaction as the
-- state change while the caller holds the aggregate row lock.
CREATE TABLE knowledge.knowledge_events (
    domain text COLLATE "C" NOT NULL CHECK (domain = 'knowledge'),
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
    payload_hash text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(payload_hash)),
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT knowledge_event_id_unique UNIQUE (tenant_id, caller_id, event_id)
);

CREATE TABLE knowledge.knowledge_idempotency (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    operation text COLLATE "C" NOT NULL CHECK (operation <> ''),
    principal_digest text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(principal_digest)),
    idempotency_key text COLLATE "C" NOT NULL CHECK (idempotency_key <> ''),
    request_hash text COLLATE "C" NOT NULL CHECK (knowledge.is_digest(request_hash)),
    response_status integer NOT NULL CHECK (response_status BETWEEN 100 AND 599),
    response_body jsonb NOT NULL CHECK (jsonb_typeof(response_body) = 'object'),
    document_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, operation, principal_digest, idempotency_key)
);

CREATE INDEX knowledge_idempotency_document_idx
    ON knowledge.knowledge_idempotency USING gin (document_ids);

DO $$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'knowledge_bases', 'index_revisions', 'documents', 'document_versions', 'chunks',
        'upload_sessions', 'knowledge_tasks', 'retrieval_records', 'knowledge_events',
        'knowledge_idempotency'
    ] LOOP
        EXECUTE format('ALTER TABLE knowledge.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE knowledge.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'CREATE POLICY caller_scope ON knowledge.%I USING (
                knowledge.caller_scope_matches(tenant_id, caller_id)
            ) WITH CHECK (
                knowledge.caller_scope_matches(tenant_id, caller_id)
            )',
            table_name
        );
    END LOOP;
END
$$;

GRANT USAGE ON SCHEMA knowledge TO knowledge_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA knowledge TO knowledge_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA knowledge TO knowledge_app;
