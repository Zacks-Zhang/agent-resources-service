"""能力视图控制面 SQL；所有 caller 查询都带完整作用域。"""

from __future__ import annotations

SCOPE = "tenant_id = :tenant_id AND caller_id = :caller_id AND workspace_id = :workspace_id"

LOCK = "SELECT pg_advisory_xact_lock(hashtext('mcp-capability-view'), hashtext(:scope_key))"

HEAD_COLUMNS = """head_epoch, snapshot_revision, snapshot_digest, overlay_revision,
    overlay_digest, basis_digest, updated_at, updated_by"""

HEAD_FOR_UPDATE = f"""
SELECT {HEAD_COLUMNS} FROM mcp.capability_view_heads
WHERE {SCOPE} FOR UPDATE
"""

HEAD = f"""
SELECT {HEAD_COLUMNS} FROM mcp.capability_view_heads WHERE {SCOPE}
"""

SNAPSHOT = f"""
SELECT snapshot_revision, schema_version, snapshot_digest, alias_map_digest,
       source_set_digest, signing_key_id, signing_key_revision, view_signature, created_at
FROM mcp.capability_snapshots
WHERE {SCOPE} AND snapshot_revision = :snapshot_revision
"""

MAPPINGS = f"""
SELECT mapping_id, binding_id, binding_revision, source_type, capability_kind,
       public_name, original_locator, descriptor_digest
FROM mcp.capability_mappings
WHERE {SCOPE} AND snapshot_revision = :snapshot_revision
ORDER BY mapping_id
"""

ALIAS_ENTRIES = f"""
SELECT mapping_id, binding_id, capability_kind, original_locator, public_name
FROM mcp.alias_map_entries
WHERE {SCOPE} AND snapshot_revision = :snapshot_revision
ORDER BY mapping_id
"""

MIGRATIONS = f"""
SELECT from_mapping_id, to_mapping_id, reason, approval_evidence, effective_snapshot_revision
FROM mcp.mapping_migrations
WHERE {SCOPE} AND effective_snapshot_revision = :snapshot_revision
ORDER BY from_mapping_id, to_mapping_id
"""

OVERLAY = f"""
SELECT snapshot_revision, overlay_revision, overlay_digest, basis_digest, mapping_count, created_at
FROM mcp.route_availability_overlays
WHERE {SCOPE} AND snapshot_revision = :snapshot_revision AND overlay_revision = :overlay_revision
"""

OVERLAY_ENTRIES = f"""
SELECT mapping_id, available, reason, binding_control_revision, trust_view_revision,
       health_revision, observed_at, retry_after
FROM mcp.route_availability_entries
WHERE {SCOPE} AND snapshot_revision = :snapshot_revision AND overlay_revision = :overlay_revision
ORDER BY mapping_id
"""

BINDINGS = f"""
SELECT binding_id, binding_revision, source_type, facade_contract_revision
FROM mcp.workspace_binding_configs WHERE {SCOPE} ORDER BY binding_id
"""

VIEW_CONFIG = f"""
SELECT exposure_config_revision, alias_config_revision
FROM mcp.workspace_view_configs WHERE {SCOPE}
"""

INSERT_SNAPSHOT = """
INSERT INTO mcp.capability_snapshots (
    tenant_id, caller_id, workspace_id, snapshot_revision, schema_version,
    snapshot_digest, alias_map_digest, source_set_digest, signing_key_id,
    signing_key_revision, view_signature, created_at
) VALUES (
    :tenant_id, :caller_id, :workspace_id, :snapshot_revision, :schema_version,
    :snapshot_digest, :alias_map_digest, :source_set_digest, :signing_key_id,
    :signing_key_revision, :view_signature, :created_at
)
"""

INSERT_MAPPING = """
INSERT INTO mcp.capability_mappings (
    tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id, binding_id,
    binding_revision, source_type, capability_kind, public_name, original_locator,
    descriptor_digest
) VALUES (
    :tenant_id, :caller_id, :workspace_id, :snapshot_revision, :mapping_id, :binding_id,
    :binding_revision, :source_type, :capability_kind, :public_name, :original_locator,
    :descriptor_digest
)
"""

INSERT_ALIAS = """
INSERT INTO mcp.alias_map_entries (
    tenant_id, caller_id, workspace_id, snapshot_revision, mapping_id, binding_id,
    capability_kind, original_locator, public_name
) VALUES (
    :tenant_id, :caller_id, :workspace_id, :snapshot_revision, :mapping_id, :binding_id,
    :capability_kind, :original_locator, :public_name
)
"""

INSERT_MIGRATION = """
INSERT INTO mcp.mapping_migrations (
    tenant_id, caller_id, workspace_id, from_mapping_id, to_mapping_id, reason,
    approval_evidence, effective_snapshot_revision, created_at
) VALUES (
    :tenant_id, :caller_id, :workspace_id, :from_mapping_id, :to_mapping_id, :reason,
    :approval_evidence, :effective_snapshot_revision, :created_at
)
"""

INSERT_OVERLAY = """
INSERT INTO mcp.route_availability_overlays (
    tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision,
    overlay_digest, basis_digest, mapping_count, created_at
) VALUES (
    :tenant_id, :caller_id, :workspace_id, :snapshot_revision, :overlay_revision,
    :overlay_digest, :basis_digest, :mapping_count, :created_at
)
"""

INSERT_ENTRY = """
INSERT INTO mcp.route_availability_entries (
    tenant_id, caller_id, workspace_id, snapshot_revision, overlay_revision, mapping_id,
    available, reason, binding_control_revision, trust_view_revision, health_revision,
    observed_at, retry_after
) VALUES (
    :tenant_id, :caller_id, :workspace_id, :snapshot_revision, :overlay_revision, :mapping_id,
    :available, :reason, :binding_control_revision, :trust_view_revision, :health_revision,
    :observed_at, :retry_after
)
"""

INSERT_HEAD = """
INSERT INTO mcp.capability_view_heads (
    tenant_id, caller_id, workspace_id, head_epoch, snapshot_revision, snapshot_digest,
    overlay_revision, overlay_digest, basis_digest, updated_at, updated_by
) VALUES (
    :tenant_id, :caller_id, :workspace_id, :head_epoch, :snapshot_revision, :snapshot_digest,
    :overlay_revision, :overlay_digest, :basis_digest, :updated_at, :updated_by
)
"""

UPDATE_HEAD = f"""
UPDATE mcp.capability_view_heads SET
    head_epoch = :head_epoch, snapshot_revision = :snapshot_revision,
    snapshot_digest = :snapshot_digest, overlay_revision = :overlay_revision,
    overlay_digest = :overlay_digest, basis_digest = :basis_digest,
    updated_at = :updated_at, updated_by = :updated_by
WHERE {SCOPE} AND head_epoch = :expected_head_epoch
"""
