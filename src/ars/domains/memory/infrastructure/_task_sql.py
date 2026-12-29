"""memory 任务仓储 SQL：lease 校验、续租、fencing 与持续对账。"""

from __future__ import annotations

from ._sql import SCOPE, TASK_FIELDS, columns

CLAIM_TASK = f"""
UPDATE memory.memory_tasks SET status = 'running', attempt = attempt + 1,
    lease_epoch = lease_epoch + 1, fencing_epoch = fencing_epoch + 1, lease_owner = :owner,
    acquired_at = :now, lease_expires_at = memory.lease_deadline(
        :now, CAST(:lease_seconds_json AS jsonb), deadline_at), heartbeat_at = :now,
    started_at = COALESCE(started_at, :now), updated_at = :now
WHERE {SCOPE} AND task_id = :task_id AND deadline_at > :now
  AND (status = 'queued' OR (status = 'running' AND lease_expires_at <= :now))
RETURNING {columns(TASK_FIELDS)}
"""

RENEW_TASK = f"""
UPDATE memory.memory_tasks SET lease_expires_at = LEAST(GREATEST(lease_expires_at,
        memory.lease_deadline(:now, CAST(:lease_seconds_json AS jsonb), deadline_at)),
        acquired_at + interval '3600 seconds'),
    heartbeat_at = :now, updated_at = :now
WHERE {SCOPE} AND task_id = :task_id AND status = 'running' AND lease_owner = :owner
  AND lease_epoch = :lease_epoch AND fencing_epoch = :fencing_epoch
  AND lease_expires_at > :now AND deadline_at > :now
RETURNING {columns(TASK_FIELDS)}
"""

FAIL_EXPIRED_TASK = f"""
WITH locked_space AS (
    SELECT 1 AS locked FROM memory.memory_spaces AS space
    WHERE space.tenant_id = :tenant_id AND space.caller_id = :caller_id
      AND space.space_id = (SELECT t.space_id FROM memory.memory_tasks AS t
        WHERE t.tenant_id = :tenant_id AND t.caller_id = :caller_id AND t.task_id = :task_id)
      FOR UPDATE
)
UPDATE memory.memory_tasks SET status = 'failed', lease_owner = NULL, acquired_at = NULL,
    lease_expires_at = NULL, heartbeat_at = NULL, finished_at = COALESCE(finished_at, :now),
    result_ref = NULL, error_code = COALESCE(error_code, 'lease_deadline_exceeded'),
    updated_at = :now
FROM locked_space WHERE {SCOPE} AND task_id = :task_id AND locked_space.locked = 1
  AND status IN ('queued', 'running') AND deadline_at <= :now
RETURNING {columns(TASK_FIELDS)}
"""
