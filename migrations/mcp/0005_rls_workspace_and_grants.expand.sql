-- ARS MCP capability view control plane: workspace-scoped RLS and least-privilege grants (expand).
--
-- Policy predicates bind (tenant, caller, workspace) to transaction-local
-- settings; capability_view_events and the four consumer tables use
-- aggregate_id as the workspace. The runtime role keeps only the
-- table/column privileges required by application SQL, and migration history is
-- invisible to it. Table owners and superusers remain a trusted
-- migration/operations boundary; no immutability triggers are added here.

CREATE FUNCTION mcp.caller_workspace_scope_matches(
    p_tenant_id text, p_caller_id text, p_workspace_id text
)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT p_tenant_id IS NOT NULL
        AND p_caller_id IS NOT NULL
        AND p_workspace_id IS NOT NULL
        AND p_tenant_id = mcp.configured_setting('app.tenant_id')
        AND p_caller_id = mcp.configured_setting('app.caller_id')
        AND p_workspace_id = mcp.configured_setting('app.workspace_id');
$function$;

DROP POLICY caller_scope ON mcp.capability_snapshots;
CREATE POLICY caller_scope ON mcp.capability_snapshots USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.capability_mappings;
CREATE POLICY caller_scope ON mcp.capability_mappings USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.alias_map_entries;
CREATE POLICY caller_scope ON mcp.alias_map_entries USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.mapping_migrations;
CREATE POLICY caller_scope ON mcp.mapping_migrations USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.route_availability_overlays;
CREATE POLICY caller_scope ON mcp.route_availability_overlays USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.route_availability_entries;
CREATE POLICY caller_scope ON mcp.route_availability_entries USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.capability_view_heads;
CREATE POLICY caller_scope ON mcp.capability_view_heads USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.workspace_binding_configs;
CREATE POLICY caller_scope ON mcp.workspace_binding_configs USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.workspace_view_configs;
CREATE POLICY caller_scope ON mcp.workspace_view_configs USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.refresh_tasks;
CREATE POLICY caller_scope ON mcp.refresh_tasks USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.refresh_requests;
CREATE POLICY caller_scope ON mcp.refresh_requests USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, workspace_id)
);
DROP POLICY caller_scope ON mcp.capability_view_events;
CREATE POLICY caller_scope ON mcp.capability_view_events USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
);
DROP POLICY caller_scope ON mcp.capability_view_event_cursors;
CREATE POLICY caller_scope ON mcp.capability_view_event_cursors USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
);
DROP POLICY caller_scope ON mcp.capability_view_event_inbox;
CREATE POLICY caller_scope ON mcp.capability_view_event_inbox USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
);
DROP POLICY caller_scope ON mcp.capability_view_event_gaps;
CREATE POLICY caller_scope ON mcp.capability_view_event_gaps USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
);
DROP POLICY caller_scope ON mcp.capability_view_event_conflicts;
CREATE POLICY caller_scope ON mcp.capability_view_event_conflicts USING (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
) WITH CHECK (
    mcp.caller_workspace_scope_matches(tenant_id, caller_id, aggregate_id)
);

DROP FUNCTION mcp.caller_scope_matches(text, text);

REVOKE ALL ON ALL TABLES IN SCHEMA mcp FROM mcp_app;
REVOKE ALL ON TABLE mcp._ars_migration_history FROM mcp_app;

GRANT SELECT, INSERT ON mcp.capability_snapshots TO mcp_app;
GRANT SELECT, INSERT ON mcp.capability_mappings TO mcp_app;
GRANT SELECT, INSERT ON mcp.alias_map_entries TO mcp_app;
GRANT SELECT, INSERT ON mcp.mapping_migrations TO mcp_app;
GRANT SELECT, INSERT ON mcp.route_availability_overlays TO mcp_app;
GRANT SELECT, INSERT ON mcp.route_availability_entries TO mcp_app;
GRANT SELECT, INSERT, UPDATE ON mcp.capability_view_heads TO mcp_app;
GRANT SELECT, INSERT, DELETE ON mcp.workspace_binding_configs TO mcp_app;
GRANT SELECT, INSERT, UPDATE ON mcp.workspace_view_configs TO mcp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.refresh_tasks TO mcp_app;
GRANT SELECT, INSERT ON mcp.refresh_requests TO mcp_app;
GRANT SELECT, INSERT ON mcp.capability_view_events TO mcp_app;
GRANT UPDATE (published_at, lease_owner, lease_epoch, lease_expires_at)
    ON mcp.capability_view_events TO mcp_app;
GRANT SELECT, INSERT ON mcp.capability_view_event_cursors TO mcp_app;
GRANT UPDATE (last_applied_seq) ON mcp.capability_view_event_cursors TO mcp_app;
GRANT SELECT, INSERT ON mcp.capability_view_event_inbox TO mcp_app;
GRANT SELECT, INSERT, DELETE ON mcp.capability_view_event_gaps TO mcp_app;
GRANT UPDATE (expected_seq, observed_seq, event_id, payload_hash, updated_at)
    ON mcp.capability_view_event_gaps TO mcp_app;
GRANT SELECT, INSERT ON mcp.capability_view_event_conflicts TO mcp_app;
GRANT SELECT, INSERT ON mcp.signing_keys TO mcp_app;
GRANT SELECT, INSERT ON mcp.signing_key_events TO mcp_app;
GRANT SELECT, INSERT ON mcp.signing_key_event_cursors TO mcp_app;
GRANT UPDATE (last_revision, last_event_id, updated_at)
    ON mcp.signing_key_event_cursors TO mcp_app;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mcp FROM PUBLIC, mcp_app;
GRANT EXECUTE ON FUNCTION mcp.is_digest(text) TO mcp_app;
GRANT EXECUTE ON FUNCTION mcp.configured_setting(text) TO mcp_app;
GRANT EXECUTE ON FUNCTION mcp.caller_workspace_scope_matches(text, text, text) TO mcp_app;
