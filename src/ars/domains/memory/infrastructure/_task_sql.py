"""memory 任务仓储 SQL：lease 校验、续租、fencing 与持续对账。"""

from __future__ import annotations

from ._sql import SCOPE, columns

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

CLAIM_TASK = f"""
UPDATE memory.memory_tasks SET
    status = 'running', attempt = attempt + 1, lease_epoch = lease_epoch + 1,
    fencing_epoch = fencing_epoch + 1, lease_owner = :owner, acquired_at = :now,
    lease_expires_at = memory.lease_deadline(
        :now, CAST(:lease_seconds_json AS jsonb), deadline_at
    ),
    heartbeat_at = :now, started_at = COALESCE(started_at, :now), updated_at = :now
WHERE {SCOPE} AND task_id = :task_id
  AND deadline_at > :now
  AND (status = 'queued' OR (status = 'running' AND lease_expires_at <= :now))
RETURNING {columns(TASK_FIELDS)}
"""

RENEW_TASK = f"""
UPDATE memory.memory_tasks SET
    lease_expires_at = GREATEST(
        lease_expires_at,
        memory.lease_deadline(:now, CAST(:lease_seconds_json AS jsonb), deadline_at)
    ),
    heartbeat_at = :now, updated_at = :now
WHERE {SCOPE} AND task_id = :task_id AND status = 'running'
  AND lease_owner = :owner AND lease_epoch = :lease_epoch
  AND fencing_epoch = :fencing_epoch
  AND lease_expires_at > :now AND deadline_at > :now
RETURNING {columns(TASK_FIELDS)}
"""

FINISH_TASK = """
UPDATE memory.memory_tasks SET
    status = :status, external_cleanup = :external_cleanup, result_ref = :result_ref,
    error_code = :error_code, finished_at = :finished_at, updated_at = :updated_at,
    lease_owner = NULL, acquired_at = NULL, lease_expires_at = NULL, heartbeat_at = NULL
WHERE tenant_id = :tenant_id AND caller_id = :caller_id AND task_id = :task_id
  AND status = 'running' AND lease_owner = :owner
  AND lease_epoch = :lease_epoch AND fencing_epoch = :fencing_epoch
  AND lease_expires_at > :finished_at
"""

FAIL_EXPIRED_TASK = f"""
UPDATE memory.memory_tasks SET
    status = 'failed', lease_owner = NULL, acquired_at = NULL, lease_expires_at = NULL,
    heartbeat_at = NULL, finished_at = COALESCE(finished_at, :now), result_ref = NULL,
    error_code = COALESCE(error_code, 'lease_deadline_exceeded'), updated_at = :now
WHERE {SCOPE} AND task_id = :task_id AND status IN ('queued', 'running') AND deadline_at <= :now
"""
