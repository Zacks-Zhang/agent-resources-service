CREATE TABLE kernel_audit.audit_records (
    audit_id text NOT NULL,
    occurred_at timestamptz NOT NULL,
    tenant_id text NOT NULL,
    caller_id text NOT NULL,
    principal_id text NOT NULL,
    domain text NOT NULL,
    action text NOT NULL,
    outcome text NOT NULL,
    request_id text NOT NULL,
    trace_id text NOT NULL,
    request_hash text NOT NULL,
    resource_ref text NOT NULL,
    reason_code text NOT NULL,
    evidence_hash text NOT NULL,
    actor_ref text,
    user_ref text,
    client_id text,
    agent_id text,
    session_id text,
    task_id text,
    task_revision bigint,
    fencing_epoch bigint,
    event_id text,
    event_domain text,
    event_aggregate_id text,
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
    CONSTRAINT audit_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    CONSTRAINT audit_outcome_valid CHECK (
        outcome IN ('allowed', 'denied', 'succeeded', 'failed', 'outcome_unknown')
    ),
    CONSTRAINT audit_request_hash_valid CHECK (request_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT audit_evidence_hash_valid CHECK (evidence_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT audit_task_link_complete CHECK (
        num_nonnulls(task_id, task_revision, fencing_epoch) IN (0, 3)
    ),
    CONSTRAINT audit_event_link_complete CHECK (
        num_nonnulls(event_id, event_domain, event_aggregate_id, event_aggregate_seq) IN (0, 4)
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
        AND (source_revision IS NULL OR source_revision >= 0)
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

GRANT USAGE ON SCHEMA kernel_audit TO kernel_app;
GRANT SELECT, INSERT ON kernel_audit.audit_records TO kernel_app;
