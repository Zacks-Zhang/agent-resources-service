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
  AND external_cleanup <> 'confirmed'
  AND NOT EXISTS (SELECT 1 FROM memory.memory_task_reconciliation_leases AS lease
    WHERE lease.tenant_id = :tenant_id AND lease.caller_id = :caller_id
      AND lease.task_id = :task_id AND lease.finished_at IS NULL AND lease.lease_expires_at > :now)
RETURNING {columns(TASK_FIELDS)}
"""

# space 锁与下一语句的新快照共同串行 task/reconciliation claim；no-op UPDATE 保留 S01 任务行锁等待。
LOCK_TASK_SPACE = f"""
WITH s AS (SELECT 1 FROM memory.memory_spaces WHERE tenant_id=:tenant_id AND caller_id=:caller_id
    AND space_id=(SELECT t.space_id FROM memory.memory_tasks AS t WHERE t.tenant_id=:tenant_id
      AND t.caller_id=:caller_id AND t.task_id=:task_id) FOR UPDATE)
UPDATE memory.memory_tasks SET updated_at = updated_at
WHERE {SCOPE} AND task_id = :task_id AND EXISTS (SELECT 1 FROM s)
"""

RENEW_TASK = f"""
UPDATE memory.memory_tasks SET lease_expires_at = LEAST(GREATEST(lease_expires_at,
        memory.lease_deadline(:now, CAST(:lease_seconds_json AS jsonb), deadline_at)),
        acquired_at + interval '3600 seconds'),
    heartbeat_at = :now, updated_at = :now
WHERE {SCOPE} AND task_id = :task_id AND status = 'running' AND lease_owner = :owner
  AND lease_epoch = :lease_epoch AND fencing_epoch = :fencing_epoch
  AND lease_expires_at > :now AND deadline_at > :now
  AND NOT EXISTS (SELECT 1 FROM memory.memory_task_reconciliation_leases AS r
    WHERE r.tenant_id = :tenant_id AND r.caller_id = :caller_id
      AND r.task_id = :task_id AND r.finished_at IS NULL AND r.lease_expires_at > :now)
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
RECONCILIATION_LEASE_FIELDS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "task_id",
    "lease_owner",
    "lease_epoch",
) + ("acquired_at", "lease_expires_at", "heartbeat_at", "deadline_at", "finished_at")

CLAIM_RECONCILIATION_LEASE = f"""
INSERT INTO memory.memory_task_reconciliation_leases AS lease
    ({columns(RECONCILIATION_LEASE_FIELDS)})
SELECT task.tenant_id, task.caller_id, task.space_id, task.task_id, :owner, 1, :now,
    memory.lease_deadline(:now, CAST(:lease_seconds_json AS jsonb), task.deadline_at),
    :now, task.deadline_at, NULL
FROM memory.memory_tasks AS task
WHERE task.tenant_id = :tenant_id AND task.caller_id = :caller_id AND task.task_id = :task_id
  AND task.kind = 'forget' AND task.external_cleanup IN ('pending_reconciliation', 'unconfirmed')
  AND task.deadline_at > :now AND NOT (task.status = 'running' AND task.lease_expires_at > :now)
ON CONFLICT (tenant_id, caller_id, task_id) DO UPDATE SET
    lease_owner = EXCLUDED.lease_owner, lease_epoch = lease.lease_epoch + 1,
    acquired_at = EXCLUDED.acquired_at, lease_expires_at = EXCLUDED.lease_expires_at,
    heartbeat_at = EXCLUDED.heartbeat_at, deadline_at = EXCLUDED.deadline_at, finished_at = NULL
WHERE (lease.finished_at IS NOT NULL OR lease.lease_expires_at <= :now)
AND EXISTS (SELECT 1 FROM memory.memory_tasks AS c WHERE c.tenant_id = :tenant_id
    AND c.caller_id = :caller_id AND c.task_id = :task_id AND c.kind = 'forget'
    AND c.external_cleanup IN ('pending_reconciliation', 'unconfirmed') AND c.deadline_at > :now
    AND NOT (c.status = 'running' AND c.lease_expires_at > :now))
RETURNING {columns(RECONCILIATION_LEASE_FIELDS)}
"""
RENEW_RECONCILIATION_LEASE = f"""
UPDATE memory.memory_task_reconciliation_leases AS lease SET lease_expires_at = LEAST(
        GREATEST(lease.lease_expires_at,
            memory.lease_deadline(:now, CAST(:lease_seconds_json AS jsonb), lease.deadline_at)),
        lease.acquired_at + interval '3600 seconds'), heartbeat_at = :now
FROM memory.memory_tasks AS task
WHERE lease.tenant_id = :tenant_id AND lease.caller_id = :caller_id AND lease.task_id = :task_id
  AND lease.lease_owner = :owner AND lease.lease_epoch = :epoch AND lease.finished_at IS NULL
  AND lease.lease_expires_at > :now AND task.tenant_id = lease.tenant_id
  AND task.caller_id = lease.caller_id AND task.task_id = lease.task_id AND task.kind = 'forget'
  AND task.external_cleanup IN ('pending_reconciliation', 'unconfirmed') AND task.deadline_at > :now
  AND NOT (task.status = 'running' AND task.lease_expires_at > :now)
RETURNING {columns(RECONCILIATION_LEASE_FIELDS, prefix="lease.")}
"""

FINISH_RECONCILIATION_LEASE = f"""
UPDATE memory.memory_task_reconciliation_leases AS l SET finished_at = :now, heartbeat_at = :now
WHERE l.tenant_id = :tenant_id AND l.caller_id = :caller_id AND l.task_id = :task_id
  AND l.lease_owner = :owner AND l.lease_epoch = :epoch AND l.finished_at IS NULL
  AND l.lease_expires_at > :now AND EXISTS (SELECT 1 FROM memory.memory_tasks AS t
    WHERE t.tenant_id = l.tenant_id AND t.caller_id = l.caller_id AND t.task_id = l.task_id
    AND t.kind = 'forget' AND t.external_cleanup IN ('pending_reconciliation', 'unconfirmed')
    AND t.deadline_at > :now)
RETURNING {columns(RECONCILIATION_LEASE_FIELDS, prefix="l.")}
"""

UPDATE_RECONCILED_TASK = f"""
UPDATE memory.memory_tasks AS task SET external_cleanup = :external_cleanup, updated_at = :now
FROM memory.memory_task_reconciliation_leases AS lease
WHERE task.tenant_id = :tenant_id AND task.caller_id = :caller_id AND task.task_id = :task_id
  AND task.kind = 'forget' AND task.external_cleanup IN ('pending_reconciliation', 'unconfirmed')
  AND task.deadline_at > :now AND lease.tenant_id = task.tenant_id
  AND lease.caller_id = task.caller_id AND lease.task_id = task.task_id
  AND lease.lease_owner = :owner AND lease.lease_epoch = :epoch AND lease.finished_at = :now
RETURNING {columns(TASK_FIELDS, prefix="task.")}
"""
