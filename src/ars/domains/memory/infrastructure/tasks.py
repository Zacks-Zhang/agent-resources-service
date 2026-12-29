"""ConsolidationTask 仓储：lease CAS、终态写入与对账列表。"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.memory.domain.enums import ExternalCleanup
from ars.domains.memory.domain.errors import StaleLease, TaskNotFound
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.tasks import MemoryTask, ReconciliationLease, validate_lease_seconds

from ._rows import task_from_row
from ._session import (
    datetime_value,
    int_value,
    optional_datetime,
    row_count,
    scope_parameters,
    text_value,
    uuid_value,
)
from ._sql import (
    FINISH_TASK,
    INSERT_TASK,
    LATEST_FORGET,
    RECONCILABLE,
    SET_EXTERNAL_CLEANUP,
    SPACE_FOR_UPDATE,
    TASK_BY_ID,
)
from ._task_sql import (
    CLAIM_RECONCILIATION_LEASE,
    CLAIM_TASK,
    FAIL_EXPIRED_TASK,
    FINISH_RECONCILIATION_LEASE,
    LOCK_TASK_SPACE,
    RENEW_RECONCILIATION_LEASE,
    RENEW_TASK,
    UPDATE_RECONCILED_TASK,
)


class PostgresTaskRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, task: MemoryTask) -> None:
        await self._session.execute(text(INSERT_TASK), _parameters(task))

    async def get(self, scope: CallerScope, task_id: UUID) -> MemoryTask | None:
        return await self._one(TASK_BY_ID, scope_parameters(scope) | {"task_id": task_id})

    async def latest_forget(self, scope: CallerScope, space_id: str) -> MemoryTask | None:
        return await self._one(LATEST_FORGET, scope_parameters(scope) | {"space_id": space_id})

    async def claim(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> MemoryTask | None:
        lease_seconds = validate_lease_seconds(lease_seconds)
        values = scope_parameters(scope)
        locked = await self._session.execute(text(LOCK_TASK_SPACE), values | {"task_id": task_id})
        if row_count(locked) != 1:
            return None
        current = now if isinstance(now, datetime) else now()
        claimed = await self._one(
            CLAIM_TASK,
            values
            | {
                "task_id": task_id,
                "owner": owner,
                "now": current,
                "lease_seconds_json": json.dumps(lease_seconds),
            },
        )
        if claimed is None:
            return await self._fail_expired(scope, task_id, current)
        return claimed

    async def renew(
        self,
        scope: CallerScope,
        task: MemoryTask,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> MemoryTask:
        lease_seconds = validate_lease_seconds(lease_seconds)
        values = scope_parameters(scope)
        await self._lock_space(values, task.space_id)
        current = now if isinstance(now, datetime) else now()
        renewed = await self._one(
            RENEW_TASK,
            values
            | {
                "task_id": task.task_id,
                "owner": owner,
                "now": current,
                "lease_epoch": task.lease_epoch,
                "fencing_epoch": task.fencing_epoch,
                "lease_seconds_json": json.dumps(lease_seconds),
            },
        )
        if renewed is None:
            failed = await self._fail_expired(scope, task.task_id, current)
            if failed is not None:
                return failed
            raise StaleLease("memory task lease no longer matches this worker")
        return renewed

    async def finish(
        self, scope: CallerScope, task: MemoryTask, *, owner: str
    ) -> MemoryTask | None:
        result = await self._session.execute(
            text(FINISH_TASK),
            scope_parameters(scope)
            | {
                "task_id": task.task_id,
                "owner": owner,
                "lease_epoch": task.lease_epoch,
                "fencing_epoch": task.fencing_epoch,
                "status": task.status.value,
                "external_cleanup": task.external_cleanup.value,
                "result_ref": task.result_ref,
                "error_code": task.error_code,
                "finished_at": task.finished_at,
                "updated_at": task.updated_at,
            },
        )
        if row_count(result) != 1:
            assert task.finished_at is not None
            failed = await self._fail_expired(scope, task.task_id, task.finished_at)
            if failed is not None:
                return failed
            raise StaleLease("memory task lease no longer matches this worker")

    async def claim_reconciliation(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> ReconciliationLease | None:
        lease_seconds = validate_lease_seconds(lease_seconds)
        values = scope_parameters(scope)
        locked = await self._session.execute(text(LOCK_TASK_SPACE), values | {"task_id": task_id})
        if row_count(locked) != 1:
            return None
        params = values | {
            "task_id": task_id,
            "owner": owner,
            "now": now if isinstance(now, datetime) else now(),
            "lease_seconds_json": str(lease_seconds),
        }
        return await self._lease(CLAIM_RECONCILIATION_LEASE, params)

    async def renew_reconciliation(
        self,
        scope: CallerScope,
        lease: ReconciliationLease,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> ReconciliationLease:
        lease_seconds = validate_lease_seconds(lease_seconds)
        params = scope_parameters(scope) | {
            "task_id": lease.task_id,
            "owner": owner,
            "epoch": lease.epoch,
            "lease_seconds_json": str(lease_seconds),
        }
        await self._lock_space(params, lease.space_id)
        params["now"] = now if isinstance(now, datetime) else now()
        renewed = await self._lease(RENEW_RECONCILIATION_LEASE, params)
        if renewed is None:
            raise StaleLease("memory reconciliation lease no longer matches this worker")
        return renewed

    async def finish_reconciliation(
        self,
        scope: CallerScope,
        lease: ReconciliationLease,
        *,
        owner: str,
        now: datetime,
        external_cleanup: ExternalCleanup,
    ) -> MemoryTask:
        params = scope_parameters(scope) | {"task_id": lease.task_id, "owner": owner}
        params |= {"epoch": lease.epoch, "now": now, "external_cleanup": external_cleanup.value}
        await self._lock_space(params, lease.space_id)
        result = await self._session.execute(text(FINISH_RECONCILIATION_LEASE), params)
        if row_count(result) != 1:
            raise StaleLease("memory reconciliation lease no longer matches this worker")
        task = await self._one(UPDATE_RECONCILED_TASK, params)
        if task is None:
            raise StaleLease("memory reconciliation task is no longer eligible")
        return task

    async def set_external_cleanup(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        external_cleanup: ExternalCleanup,
        now: datetime,
    ) -> None:
        result = await self._session.execute(
            text(SET_EXTERNAL_CLEANUP),
            scope_parameters(scope)
            | {"task_id": task_id, "external_cleanup": external_cleanup.value, "now": now},
        )
        if row_count(result) != 1:
            raise TaskNotFound("memory task is not found")

    async def _lock_space(self, values: dict[str, object], space_id: str) -> None:
        await self._session.execute(text(SPACE_FOR_UPDATE), values | {"space_id": space_id})

    async def list_reconcilable(self, scope: CallerScope, space_id: str) -> tuple[MemoryTask, ...]:
        rows = (
            (
                await self._session.execute(
                    text(RECONCILABLE), scope_parameters(scope) | {"space_id": space_id}
                )
            )
            .mappings()
            .all()
        )
        return tuple(task_from_row(row) for row in rows)

    async def _one(self, statement: str, params: dict[str, object]) -> MemoryTask | None:
        row = (await self._session.execute(text(statement), params)).mappings().one_or_none()
        return None if row is None else task_from_row(row)

    async def _lease(self, sql: str, params: dict[str, object]) -> ReconciliationLease | None:
        row = (await self._session.execute(text(sql), params)).mappings().one_or_none()
        return None if row is None else _lease_from_row(row)

    async def _fail_expired(
        self, scope: CallerScope, task_id: UUID, now: datetime
    ) -> MemoryTask | None:
        return await self._one(
            FAIL_EXPIRED_TASK,
            scope_parameters(scope) | {"task_id": task_id, "now": now},
        )


# fmt: off
def _lease_from_row(row: Mapping[str, Any]) -> ReconciliationLease:
    tv, dv = text_value, datetime_value
    return ReconciliationLease(
        CallerScope(tv(row, "tenant_id"), tv(row, "caller_id")),
        tv(row, "space_id"), uuid_value(row, "task_id"), tv(row, "lease_owner"),
        int_value(row, "lease_epoch"), dv(row, "acquired_at"), dv(row, "lease_expires_at"),
        dv(row, "heartbeat_at"), dv(row, "deadline_at"), optional_datetime(row, "finished_at"),
    )
# fmt: on


def _parameters(task: MemoryTask) -> dict[str, object]:
    return scope_parameters(task.caller) | {
        "space_id": task.space_id,
        "task_id": task.task_id,
        "kind": task.kind.value,
        "operation": task.kind.value,
        "status": task.status.value,
        "request_hash": task.request_hash,
        "owner_digest": task.owner_digest,
        "authz_context_hash": task.authz_context_hash,
        "attempt": task.attempt,
        "deadline_at": task.deadline_at,
        "lease_owner": task.lease_owner,
        "lease_epoch": task.lease_epoch,
        "fencing_epoch": task.fencing_epoch,
        "acquired_at": task.acquired_at,
        "lease_expires_at": task.lease_expires_at,
        "heartbeat_at": task.heartbeat_at,
        "started_at": task.started_at,
        "finished_at": task.finished_at,
        "external_cleanup": task.external_cleanup.value,
        "result_ref": task.result_ref,
        "error_code": task.error_code,
        "max_items": task.max_items,
        "created_at": task.created_at,
        "updated_at": task.updated_at,
    }
