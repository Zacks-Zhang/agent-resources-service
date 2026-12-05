"""手工记忆域 SQL 列清单与静态语句；所有 caller 查询都带完整作用域。"""

from __future__ import annotations

SCOPE = "tenant_id = :tenant_id AND caller_id = :caller_id"

SPACE_FIELDS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "status",
    "retention_days",
    "revision",
    "forgotten_at",
    "created_at",
    "updated_at",
)
EPISODE_FIELDS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "episode_id",
    "actor_kind",
    "actor_ref",
    "occurred_at",
    "observed_at",
    "source_ref",
    "sensitivity",
    "content",
    "content_digest",
    "created_at",
)
ITEM_FIELDS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "item_id",
    "kind",
    "content",
    "user_issuer",
    "user_subject",
    "agent_issuer",
    "agent_id",
    "session_issuer",
    "session_id",
    "session_epoch",
    "valid_from",
    "valid_until",
    "importance",
    "status",
    "current_revision",
    "tombstoned_at",
    "observed_at",
    "created_at",
    "updated_at",
)
PROVENANCE_FIELDS = (
    "space_id",
    "item_id",
    "provenance_id",
    "source_kind",
    "source_ref",
    "episode_id",
    "created_at",
)
REVISION_FIELDS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "item_id",
    "revision",
    "parent_revision",
    "change_type",
    "state",
    "resolution",
    "content",
    "valid_from",
    "valid_until",
    "importance",
    "item_status",
    "reason",
    "actor_ref",
    "created_at",
)
TASK_FIELDS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "task_id",
    "kind",
    "operation",
    "status",
    "request_hash",
    "owner_digest",
    "authz_context_hash",
    "attempt",
    "deadline_at",
    "lease_owner",
    "lease_epoch",
    "fencing_epoch",
    "acquired_at",
    "lease_expires_at",
    "heartbeat_at",
    "started_at",
    "finished_at",
    "external_cleanup",
    "result_ref",
    "error_code",
    "max_items",
    "created_at",
    "updated_at",
)


def columns(fields: tuple[str, ...], prefix: str = "") -> str:
    return ", ".join(f"{prefix}{field}" for field in fields)


def placeholders(fields: tuple[str, ...]) -> str:
    return ", ".join(f":{field}" for field in fields)


SPACE_FOR_UPDATE = f"""
SELECT {columns(SPACE_FIELDS)} FROM memory.memory_spaces
WHERE {SCOPE} AND space_id = :space_id
FOR UPDATE
"""

SPACE_BY_ID = f"""
SELECT {columns(SPACE_FIELDS)} FROM memory.memory_spaces
WHERE {SCOPE} AND space_id = :space_id
"""

INSERT_SPACE = f"""
INSERT INTO memory.memory_spaces ({columns(SPACE_FIELDS)}) VALUES ({placeholders(SPACE_FIELDS)})
"""

UPDATE_SPACE = f"""
UPDATE memory.memory_spaces SET
    status = :status, retention_days = :retention_days, revision = :revision,
    forgotten_at = :forgotten_at, updated_at = :updated_at
WHERE {SCOPE} AND space_id = :space_id AND revision = :expected_revision
"""

EPISODE_BY_ID = f"""
SELECT {columns(EPISODE_FIELDS, "e.")} FROM memory.memory_episodes e
JOIN memory.memory_spaces s
  ON s.tenant_id = e.tenant_id AND s.caller_id = e.caller_id AND s.space_id = e.space_id
WHERE e.tenant_id = :tenant_id AND e.caller_id = :caller_id AND e.episode_id = :episode_id
  AND s.status = 'active'
"""

INSERT_EPISODE = f"""
INSERT INTO memory.memory_episodes ({columns(EPISODE_FIELDS)})
VALUES ({placeholders(EPISODE_FIELDS)})
"""

ITEM_BY_ID = f"""
SELECT {columns(ITEM_FIELDS, "i.")} FROM memory.memory_items i
JOIN memory.memory_spaces s
  ON s.tenant_id = i.tenant_id AND s.caller_id = i.caller_id AND s.space_id = i.space_id
WHERE i.tenant_id = :tenant_id AND i.caller_id = :caller_id AND i.item_id = :item_id
  AND s.status = 'active' AND {{visibility}}
"""

ITEM_FOR_UPDATE = ITEM_BY_ID + "FOR UPDATE OF i\n"

ACTIVE_ITEMS_FOR_UPDATE = f"""
SELECT {columns(ITEM_FIELDS, "i.")} FROM memory.memory_items i
WHERE i.tenant_id = :tenant_id AND i.caller_id = :caller_id AND i.space_id = :space_id
  AND i.status = 'active'
ORDER BY i.item_id
FOR UPDATE
"""

UNFORGOTTEN_ITEMS_FOR_UPDATE = f"""
SELECT {columns(ITEM_FIELDS, "i.")} FROM memory.memory_items i
WHERE i.tenant_id = :tenant_id AND i.caller_id = :caller_id AND i.space_id = :space_id
  AND i.status IN ('active', 'invalidated')
ORDER BY i.item_id
FOR UPDATE
"""

INSERT_ITEM = f"""
INSERT INTO memory.memory_items ({columns(ITEM_FIELDS)}) VALUES ({placeholders(ITEM_FIELDS)})
"""

UPDATE_ITEM = """
UPDATE memory.memory_items SET
    content = :content, valid_from = :valid_from, valid_until = :valid_until,
    importance = :importance, status = :status, current_revision = :revision,
    tombstoned_at = :tombstoned_at, updated_at = :updated_at
WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND item_id = :item_id
  AND current_revision = :expected_revision
"""

INSERT_PROVENANCE = f"""
INSERT INTO memory.memory_provenance (tenant_id, caller_id, {columns(PROVENANCE_FIELDS)})
VALUES (:tenant_id, :caller_id, {placeholders(PROVENANCE_FIELDS)})
"""

PROVENANCE_BY_ITEM = f"""
SELECT {columns(PROVENANCE_FIELDS)} FROM memory.memory_provenance
WHERE {SCOPE} AND space_id = :space_id AND item_id = :item_id
ORDER BY provenance_id
"""

PROVENANCE_FOR_ITEMS = f"""
SELECT {columns(PROVENANCE_FIELDS)} FROM memory.memory_provenance
WHERE {SCOPE} AND item_id = ANY(:item_ids)
ORDER BY item_id, provenance_id
"""

INSERT_REVISION = f"""
INSERT INTO memory.memory_revisions ({columns(REVISION_FIELDS)})
VALUES ({placeholders(REVISION_FIELDS)})
"""

REVISIONS_BY_ITEM = f"""
SELECT {columns(REVISION_FIELDS)} FROM memory.memory_revisions
WHERE {SCOPE} AND item_id = :item_id
ORDER BY revision
"""

REVISION_BY_NUMBER = f"""
SELECT {columns(REVISION_FIELDS)} FROM memory.memory_revisions
WHERE {SCOPE} AND item_id = :item_id AND revision = :revision
"""

REVISIONS_FOR_ITEMS = f"""
SELECT {columns(REVISION_FIELDS)} FROM memory.memory_revisions
WHERE {SCOPE} AND item_id = ANY(:item_ids)
ORDER BY item_id, revision
"""

NEXT_REVISION = f"""
SELECT COALESCE(MAX(revision), 0) + 1 AS next_revision FROM memory.memory_revisions
WHERE {SCOPE} AND item_id = :item_id
"""

UPDATE_REVISION_STATE = f"""
UPDATE memory.memory_revisions SET state = :state, resolution = :resolution
WHERE {SCOPE} AND item_id = :item_id AND revision = :revision
"""

INSERT_TASK = f"""
INSERT INTO memory.memory_tasks ({columns(TASK_FIELDS)}) VALUES ({placeholders(TASK_FIELDS)})
"""

TASK_BY_ID = f"""
SELECT {columns(TASK_FIELDS)} FROM memory.memory_tasks
WHERE {SCOPE} AND task_id = :task_id
"""

LATEST_FORGET = f"""
SELECT {columns(TASK_FIELDS)} FROM memory.memory_tasks
WHERE {SCOPE} AND space_id = :space_id AND kind = 'forget'
ORDER BY created_at DESC, task_id DESC
LIMIT 1
"""

RECONCILABLE = f"""
SELECT {columns(TASK_FIELDS)} FROM memory.memory_tasks
WHERE {SCOPE} AND space_id = :space_id AND kind = 'forget'
  AND external_cleanup IN ('pending_reconciliation', 'unconfirmed')
ORDER BY created_at, task_id
"""

CLAIM_TASK = f"""
UPDATE memory.memory_tasks SET
    status = 'running', attempt = attempt + 1, lease_epoch = lease_epoch + 1,
    fencing_epoch = fencing_epoch + 1, lease_owner = :owner, acquired_at = :now,
    lease_expires_at = :now + CAST(:lease_seconds AS integer) * interval '1 second',
    heartbeat_at = :now, started_at = COALESCE(started_at, :now), updated_at = :now
WHERE {SCOPE} AND task_id = :task_id
  AND (status = 'queued' OR (status = 'running' AND lease_expires_at <= :now))
RETURNING {columns(TASK_FIELDS)}
"""

FINISH_TASK = f"""
UPDATE memory.memory_tasks SET
    status = :status, external_cleanup = :external_cleanup, result_ref = :result_ref,
    error_code = :error_code, finished_at = :finished_at, updated_at = :updated_at,
    lease_owner = NULL, acquired_at = NULL, lease_expires_at = NULL, heartbeat_at = NULL
WHERE {SCOPE} AND task_id = :task_id AND lease_owner = :owner
  AND lease_epoch = :lease_epoch AND fencing_epoch = :fencing_epoch
"""

SET_EXTERNAL_CLEANUP = f"""
UPDATE memory.memory_tasks SET external_cleanup = :external_cleanup, updated_at = :now
WHERE {SCOPE} AND task_id = :task_id
"""

INSERT_EXPORT = """
INSERT INTO memory.memory_export_artifacts (
    tenant_id, caller_id, space_id, task_id, document, byte_size, created_at
) VALUES (
    :tenant_id, :caller_id, :space_id, :task_id, CAST(:document AS jsonb), :byte_size, :created_at
)
"""

EXPORT_BY_TASK = """
SELECT tenant_id, caller_id, space_id, task_id, document, byte_size, created_at
FROM memory.memory_export_artifacts
WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND task_id = :task_id
"""

DELETE_EXPORTS_SPACE = f"""
DELETE FROM memory.memory_export_artifacts
WHERE {SCOPE} AND space_id = :space_id
"""

INSERT_EVENT = """
INSERT INTO memory.memory_events (
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, event_type, occurred_at,
    schema_version, trace_id, payload_json, payload_hash, published_at
) VALUES (
    :domain, :tenant_id, :caller_id, :aggregate_id,
    (SELECT COALESCE(MAX(aggregate_seq), 0) + 1 FROM memory.memory_events
     WHERE domain = :domain AND tenant_id = :tenant_id AND caller_id = :caller_id
       AND aggregate_id = :aggregate_id),
    :event_id, :event_type, :occurred_at, :schema_version, :trace_id,
    CAST(:payload_json AS jsonb), :payload_hash, NULL
)
RETURNING aggregate_seq
"""

IDEMPOTENCY_BY_KEY = f"""
SELECT operation, idempotency_key, request_hash, response_status, response_body, created_at,
       principal_digest, space_id
FROM memory.memory_idempotency
WHERE {SCOPE} AND operation = :operation AND idempotency_key = :idempotency_key
  AND principal_digest = :principal_digest
"""

INSERT_IDEMPOTENCY = """
INSERT INTO memory.memory_idempotency (
    tenant_id, caller_id, operation, principal_digest, space_id, idempotency_key, request_hash,
    response_status, response_body, created_at
) VALUES (
    :tenant_id, :caller_id, :operation, :principal_digest, :space_id, :idempotency_key,
    :request_hash, :response_status, CAST(:response_body AS jsonb), clock_timestamp()
)
"""

DELETE_IDEMPOTENCY_SPACE = f"""
DELETE FROM memory.memory_idempotency
WHERE {SCOPE} AND space_id = :space_id
"""

LOCK_IDEMPOTENCY = """
SELECT pg_advisory_xact_lock(hashtext('memory-idempotency'), hashtext(:material))
"""

LOCK_SPACE_IDENTITY = """
SELECT pg_advisory_xact_lock(hashtext('memory-space-identity'), hashtext(:material))
"""
