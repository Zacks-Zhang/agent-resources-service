CREATE TABLE kernel_audit.audit_records (
    audit_id text COLLATE "C" NOT NULL,
    occurred_at timestamptz NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    principal_id text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    action text COLLATE "C" NOT NULL,
    outcome text COLLATE "C" NOT NULL,
    request_id text COLLATE "C" NOT NULL,
    trace_id text COLLATE "C" NOT NULL,
    request_hash text COLLATE "C" NOT NULL,
    resource_digest text COLLATE "C" NOT NULL,
    reason_code text COLLATE "C" NOT NULL,
    evidence_hash text COLLATE "C" NOT NULL,
    actor_digest text COLLATE "C",
    user_digest text COLLATE "C",
    client_digest text COLLATE "C",
    agent_digest text COLLATE "C",
    session_digest text COLLATE "C",
    task_id text COLLATE "C",
    task_revision bigint,
    fencing_epoch bigint,
    event_id text COLLATE "C",
    event_domain text COLLATE "C",
    event_aggregate_id text COLLATE "C",
    event_aggregate_seq bigint,
    provider_revision bigint,
    plugin_revision bigint,
    manifest_revision bigint,
    policy_revision bigint,
    source_revision bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, audit_id),
    CONSTRAINT audit_identity_nonempty CHECK (
        tenant_id <> '' AND caller_id <> '' AND principal_id <> '' AND audit_id <> ''
    ),
    CONSTRAINT audit_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT audit_id_format_valid CHECK (
        audit_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT audit_principal_id_format_valid CHECK (
        principal_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT audit_request_id_format_valid CHECK (
        request_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT audit_action_format_valid CHECK (
        action ~ '^[a-z][a-z0-9_.:-]{0,127}$'
    ),
    CONSTRAINT audit_reason_code_format_valid CHECK (
        reason_code ~ '^[a-z][a-z0-9_.-]{0,127}$'
    ),
    CONSTRAINT audit_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    CONSTRAINT audit_outcome_valid CHECK (
        outcome IN ('allowed', 'denied', 'succeeded', 'failed', 'outcome_unknown')
    ),
    CONSTRAINT audit_request_hash_valid CHECK (request_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT audit_evidence_hash_valid CHECK (evidence_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT audit_resource_digest_valid CHECK (resource_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT audit_actor_digest_valid CHECK (
        actor_digest IS NULL OR actor_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT audit_user_digest_valid CHECK (
        user_digest IS NULL OR user_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT audit_client_digest_valid CHECK (
        client_digest IS NULL OR client_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT audit_agent_digest_valid CHECK (
        agent_digest IS NULL OR agent_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT audit_session_digest_valid CHECK (
        session_digest IS NULL OR session_digest ~ '^sha256:[0-9a-f]{64}$'
    ),
    CONSTRAINT audit_task_link_complete CHECK (
        num_nonnulls(task_id, task_revision, fencing_epoch) IN (0, 3)
    ),
    CONSTRAINT audit_event_link_complete CHECK (
        num_nonnulls(event_id, event_domain, event_aggregate_id, event_aggregate_seq) IN (0, 4)
    ),
    CONSTRAINT audit_event_id_format CHECK (
        event_id IS NULL OR event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT audit_event_aggregate_id_format CHECK (
        event_aggregate_id IS NULL
        OR event_aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT audit_task_revision_valid CHECK (task_revision IS NULL OR task_revision >= 1),
    CONSTRAINT audit_fencing_epoch_valid CHECK (fencing_epoch IS NULL OR fencing_epoch >= 0),
    CONSTRAINT audit_event_seq_valid CHECK (event_aggregate_seq IS NULL OR event_aggregate_seq >= 1),
    CONSTRAINT audit_event_domain_valid CHECK (
        event_domain IS NULL OR
        event_domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    CONSTRAINT audit_revisions_nonnegative CHECK (
        (provider_revision IS NULL OR provider_revision >= 0)
        AND (plugin_revision IS NULL OR plugin_revision >= 0)
        AND (manifest_revision IS NULL OR manifest_revision >= 0)
        AND (policy_revision IS NULL OR policy_revision >= 0)
        AND (source_revision IS NULL OR source_revision >= 1)
    ),
    CONSTRAINT audit_trace_valid CHECK (
        trace_id ~ '^[0-9a-f]{32}$' AND trace_id <> repeat('0', 32)
    )
);

CREATE INDEX audit_task_lookup ON kernel_audit.audit_records (
    tenant_id, caller_id, task_id, occurred_at, audit_id
) WHERE task_id IS NOT NULL;
CREATE INDEX audit_event_lookup ON kernel_audit.audit_records (
    tenant_id, caller_id, event_id, occurred_at, audit_id
) WHERE event_id IS NOT NULL;

ALTER TABLE kernel_audit.audit_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_audit.audit_records FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_isolation ON kernel_audit.audit_records USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);

CREATE FUNCTION kernel_audit.verify_audit_correlation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_task_revision bigint;
    v_fencing_epoch bigint;
    v_event_seq bigint;
    v_expected_source bigint;
BEGIN
    -- SELECT-only validation cannot use FOR SHARE: PostgreSQL also requires UPDATE
    -- on a source column. The INSERT snapshot validates an immutable historical fact
    -- without granting the audit writer any source-table mutation privilege.
    IF num_nonnulls(NEW.task_id, NEW.task_revision, NEW.fencing_epoch) NOT IN (0, 3)
        OR num_nonnulls(
            NEW.event_id, NEW.event_domain, NEW.event_aggregate_id, NEW.event_aggregate_seq
        ) NOT IN (0, 4) THEN
        RAISE EXCEPTION 'incomplete audit correlation' USING ERRCODE = 'A0002';
    END IF;

    IF NEW.task_id IS NOT NULL THEN
        IF NEW.task_id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
            RAISE EXCEPTION 'invalid audit task identity' USING ERRCODE = 'A0002';
        END IF;
        SELECT t.revision, t.fencing_epoch INTO v_task_revision, v_fencing_epoch
            FROM kernel_tasks.tasks AS t
            WHERE t.tenant_id = NEW.tenant_id AND t.caller_id = NEW.caller_id
            AND t.task_id = CAST(NEW.task_id AS uuid) AND t.domain = NEW.domain;
        IF NOT FOUND OR v_task_revision IS DISTINCT FROM NEW.task_revision
            OR v_fencing_epoch IS DISTINCT FROM NEW.fencing_epoch THEN
            RAISE EXCEPTION 'task facts do not match audit correlation' USING ERRCODE = 'A0002';
        END IF;
        v_expected_source := NEW.task_revision;
    END IF;

    IF NEW.event_id IS NOT NULL THEN
        SELECT e.aggregate_seq INTO v_event_seq FROM kernel_events.domain_events AS e
            WHERE e.tenant_id = NEW.tenant_id AND e.caller_id = NEW.caller_id
            AND e.event_id = NEW.event_id AND e.domain = NEW.domain
            AND e.domain = NEW.event_domain AND e.aggregate_id = NEW.event_aggregate_id;
        IF NOT FOUND OR v_event_seq IS DISTINCT FROM NEW.event_aggregate_seq THEN
            RAISE EXCEPTION 'event facts do not match audit correlation' USING ERRCODE = 'A0002';
        END IF;
        v_expected_source := NEW.event_aggregate_seq;
    END IF;

    IF NEW.source_revision IS DISTINCT FROM v_expected_source THEN
        RAISE EXCEPTION 'source revision is not derived from audit facts' USING ERRCODE = 'A0002';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER audit_correlation_verified BEFORE INSERT ON kernel_audit.audit_records
    FOR EACH ROW EXECUTE FUNCTION kernel_audit.verify_audit_correlation();

ALTER TABLE kernel_audit._ars_migration_history
    ALTER COLUMN phase TYPE text COLLATE "C",
    ALTER COLUMN revision TYPE text COLLATE "C",
    ALTER COLUMN checksum TYPE text COLLATE "C",
    ALTER COLUMN file_name TYPE text COLLATE "C";

GRANT USAGE ON SCHEMA kernel_audit TO kernel_app;
GRANT SELECT, INSERT ON kernel_audit.audit_records TO kernel_app;
REVOKE ALL ON FUNCTION kernel_audit.verify_audit_correlation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kernel_audit.verify_audit_correlation() TO kernel_app;
