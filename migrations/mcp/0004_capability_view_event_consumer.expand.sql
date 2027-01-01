-- ARS MCP capability view event consumer (expand).
--
-- Durable consumer cursors/inbox/gaps/conflicts mirror kernel.events with
-- caller-scoped RLS in this revision (S7 upgrades to the workspace dimension;
-- aggregate_id is the workspace). The inbox trigger verifies source events
-- visible in the caller scope; missing or mismatched evidence fails with A0005.

CREATE TABLE mcp.capability_view_event_cursors (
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
    CONSTRAINT cursor_aggregate_id_format CHECK (aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'),
    CONSTRAINT cursor_seq_nonnegative CHECK (last_applied_seq >= 0),
    CONSTRAINT cursor_domain_valid CHECK (domain = 'mcp')
);

CREATE TABLE mcp.capability_view_event_inbox (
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
    CONSTRAINT inbox_stream_seq_unique UNIQUE (consumer_name, domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT inbox_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> ''
        AND aggregate_id <> '' AND event_id <> ''
    ),
    CONSTRAINT inbox_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_aggregate_id_format CHECK (aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'),
    CONSTRAINT inbox_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_seq_positive CHECK (aggregate_seq >= 1),
    CONSTRAINT inbox_payload_hash_valid CHECK (payload_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT inbox_domain_valid CHECK (domain = 'mcp')
);

CREATE TABLE mcp.capability_view_event_gaps (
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
    PRIMARY KEY (consumer_name, domain, tenant_id, caller_id, aggregate_id, observed_seq),
    CONSTRAINT gap_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT gap_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT gap_aggregate_id_format CHECK (aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'),
    CONSTRAINT gap_event_id_format CHECK (event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'),
    CONSTRAINT gap_is_future CHECK (observed_seq > expected_seq AND expected_seq >= 1),
    CONSTRAINT gap_domain_valid CHECK (domain = 'mcp')
);

CREATE TABLE mcp.capability_view_event_conflicts (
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
    CONSTRAINT conflict_aggregate_id_format CHECK (aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'),
    CONSTRAINT conflict_event_id_format CHECK (event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'),
    CONSTRAINT conflict_seq_positive CHECK (expected_seq >= 1 AND observed_seq >= 1),
    CONSTRAINT conflict_domain_valid CHECK (domain = 'mcp')
);

CREATE FUNCTION mcp.verify_capability_view_event_inbox()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_event mcp.capability_view_events%ROWTYPE;
BEGIN
    SELECT * INTO v_event
        FROM mcp.capability_view_events AS e
        WHERE e.tenant_id = NEW.tenant_id AND e.caller_id = NEW.caller_id
        AND e.event_id = NEW.event_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'inbox event does not exist in the caller scope'
            USING ERRCODE = 'A0005';
    END IF;
    IF NEW.domain IS DISTINCT FROM v_event.domain
        OR NEW.aggregate_id IS DISTINCT FROM v_event.aggregate_id
        OR NEW.aggregate_seq IS DISTINCT FROM v_event.aggregate_seq
        OR NEW.event_type IS DISTINCT FROM v_event.event_type
        OR NEW.occurred_at IS DISTINCT FROM v_event.occurred_at
        OR NEW.schema_version IS DISTINCT FROM v_event.schema_version
        OR NEW.trace_id IS DISTINCT FROM v_event.trace_id
        OR NEW.payload_hash IS DISTINCT FROM v_event.payload_hash THEN
        RAISE EXCEPTION 'inbox evidence does not match the stored event'
            USING ERRCODE = 'A0005';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER capability_view_event_inbox_source_verified
    BEFORE INSERT ON mcp.capability_view_event_inbox
    FOR EACH ROW EXECUTE FUNCTION mcp.verify_capability_view_event_inbox();

REVOKE ALL ON FUNCTION mcp.verify_capability_view_event_inbox() FROM PUBLIC;

ALTER TABLE mcp.capability_view_event_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_event_cursors FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_event_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_event_inbox FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_event_gaps ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_event_gaps FORCE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_event_conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.capability_view_event_conflicts FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON mcp.capability_view_event_cursors USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.capability_view_event_inbox USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.capability_view_event_gaps USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON mcp.capability_view_event_conflicts USING (
    mcp.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    mcp.caller_scope_matches(tenant_id, caller_id)
);

GRANT SELECT, INSERT ON mcp.capability_view_event_cursors TO mcp_app;
GRANT UPDATE (last_applied_seq) ON mcp.capability_view_event_cursors TO mcp_app;
GRANT SELECT, INSERT ON mcp.capability_view_event_inbox TO mcp_app;
GRANT SELECT, INSERT, DELETE ON mcp.capability_view_event_gaps TO mcp_app;
GRANT UPDATE (
    expected_seq, observed_seq, event_id, payload_hash, updated_at
) ON mcp.capability_view_event_gaps TO mcp_app;
GRANT SELECT, INSERT ON mcp.capability_view_event_conflicts TO mcp_app;
