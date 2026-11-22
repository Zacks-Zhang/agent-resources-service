CREATE TABLE kernel_events.aggregate_heads (
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    last_event_seq bigint NOT NULL DEFAULT 0,
    business_state jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id),
    CONSTRAINT aggregate_identity_nonempty CHECK (
        tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT aggregate_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT aggregate_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    CONSTRAINT aggregate_seq_nonnegative CHECK (last_event_seq >= 0),
    CONSTRAINT aggregate_state_object CHECK (jsonb_typeof(business_state) = 'object')
);

CREATE TABLE kernel_events.domain_events (
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    aggregate_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    event_type text COLLATE "C" NOT NULL,
    occurred_at timestamptz NOT NULL,
    schema_version text COLLATE "C" NOT NULL,
    trace_id text COLLATE "C" NOT NULL,
    payload jsonb NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT domain_event_id_unique UNIQUE (tenant_id, caller_id, event_id),
    CONSTRAINT domain_event_identity_unique UNIQUE (
        domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id
    ),
    CONSTRAINT event_identity_nonempty CHECK (
        tenant_id <> '' AND caller_id <> '' AND aggregate_id <> '' AND event_id <> ''
    ),
    CONSTRAINT event_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT event_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT event_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    CONSTRAINT event_seq_positive CHECK (aggregate_seq >= 1),
    CONSTRAINT event_payload_object CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT event_payload_hash_valid CHECK (payload_hash ~ '^sha256:[0-9a-f]{64}$')
);

CREATE TABLE kernel_events.outbox_publications (
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    aggregate_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    published_at timestamptz,
    lease_owner text COLLATE "C",
    lease_epoch bigint NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT outbox_event_id_unique UNIQUE (tenant_id, caller_id, event_id),
    CONSTRAINT outbox_event_fk FOREIGN KEY (
        domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id
    ) REFERENCES kernel_events.domain_events (
        domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id
    ),
    CONSTRAINT outbox_identity_nonempty CHECK (tenant_id <> '' AND caller_id <> ''),
    CONSTRAINT outbox_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT outbox_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT outbox_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT outbox_epoch_nonnegative CHECK (lease_epoch >= 0)
);

CREATE INDEX outbox_unpublished_order ON kernel_events.outbox_publications (
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq
) WHERE published_at IS NULL;

CREATE TABLE kernel_events.consumer_cursors (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    last_applied_seq bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (consumer_name, domain, tenant_id, caller_id, aggregate_id),
    CONSTRAINT cursor_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT cursor_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT cursor_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT cursor_seq_nonnegative CHECK (last_applied_seq >= 0),
    CONSTRAINT cursor_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

CREATE TABLE kernel_events.consumer_inbox (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    aggregate_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    event_type text COLLATE "C" NOT NULL,
    occurred_at timestamptz NOT NULL,
    schema_version text COLLATE "C" NOT NULL,
    trace_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_name, tenant_id, caller_id, event_id),
    CONSTRAINT inbox_stream_seq_unique UNIQUE (
        consumer_name, domain, tenant_id, caller_id, aggregate_id, aggregate_seq
    ),
    CONSTRAINT inbox_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> ''
        AND aggregate_id <> '' AND event_id <> ''
    ),
    CONSTRAINT inbox_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_seq_positive CHECK (aggregate_seq >= 1),
    CONSTRAINT inbox_payload_hash_valid CHECK (payload_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT inbox_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

CREATE TABLE kernel_events.consumer_gaps (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    expected_seq bigint NOT NULL,
    observed_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (
        consumer_name, domain, tenant_id, caller_id, aggregate_id, observed_seq
    ),
    CONSTRAINT gap_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT gap_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT gap_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT gap_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT gap_is_future CHECK (observed_seq > expected_seq AND expected_seq >= 1),
    CONSTRAINT gap_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

CREATE TABLE kernel_events.consumer_conflicts (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    expected_seq bigint NOT NULL,
    observed_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    reason_code text COLLATE "C" NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_name, domain, tenant_id, caller_id, aggregate_id),
    CONSTRAINT conflict_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT conflict_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT conflict_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT conflict_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT conflict_seq_positive CHECK (expected_seq >= 1 AND observed_seq >= 1),
    CONSTRAINT conflict_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

ALTER TABLE kernel_events.aggregate_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.aggregate_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.domain_events FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.outbox_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.outbox_publications FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_cursors FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_inbox FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_gaps ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_gaps FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_conflicts FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_isolation ON kernel_events.aggregate_heads USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.domain_events USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.outbox_publications USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_cursors USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_inbox USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_gaps USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_conflicts USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);

ALTER TABLE kernel_events._ars_migration_history
    ALTER COLUMN phase TYPE text COLLATE "C",
    ALTER COLUMN revision TYPE text COLLATE "C",
    ALTER COLUMN checksum TYPE text COLLATE "C",
    ALTER COLUMN file_name TYPE text COLLATE "C";

GRANT USAGE ON SCHEMA kernel_events TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.domain_events TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.aggregate_heads TO kernel_app;
GRANT UPDATE (last_event_seq, business_state) ON kernel_events.aggregate_heads TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.outbox_publications TO kernel_app;
GRANT UPDATE (
    published_at, lease_owner, lease_epoch, lease_expires_at
) ON kernel_events.outbox_publications TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.consumer_cursors TO kernel_app;
GRANT UPDATE (last_applied_seq) ON kernel_events.consumer_cursors TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.consumer_inbox TO kernel_app;
GRANT SELECT, INSERT, DELETE ON kernel_events.consumer_gaps TO kernel_app;
GRANT UPDATE (
    expected_seq, observed_seq, event_id, payload_hash, updated_at
) ON kernel_events.consumer_gaps TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.consumer_conflicts TO kernel_app;
