"""ConsolidationTask 仓储：lease CAS、终态写入与对账列表。"""

from __future__ import annotations

import json
from datetime import datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.memory.domain.enums import ExternalCleanup
from ars.domains.memory.domain.errors import StaleLease, TaskNotFound
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.tasks import MemoryTask, validate_lease_seconds

from ._rows import task_from_row
from ._session import row_count, scope_parameters
from ._sql import (
    FINISH_TASK,
    INSERT_TASK,
    LATEST_FORGET,
    RECONCILABLE,
    SET_EXTERNAL_CLEANUP,
    TASK_BY_ID,
)
from ._task_sql import CLAIM_TASK, FAIL_EXPIRED_TASK, RENEW_TASK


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
        now: datetime,
        lease_seconds: int = 60,
    ) -> MemoryTask | None:
        lease_seconds = validate_lease_seconds(lease_seconds)
        claimed = await self._one(
            CLAIM_TASK,
            scope_parameters(scope)
            | {
                "task_id": task_id,
                "owner": owner,
                "now": now,
                "lease_seconds_json": json.dumps(lease_seconds),
            },
        )
        if claimed is None:
            return await self._fail_expired(scope, task_id, now)
        return claimed

    async def renew(
        self,
        scope: CallerScope,
        task: MemoryTask,
        *,
        owner: str,
        now: datetime,
        lease_seconds: int = 60,
    ) -> MemoryTask:
        lease_seconds = validate_lease_seconds(lease_seconds)
        renewed = await self._one(
            RENEW_TASK,
            scope_parameters(scope)
            | {
                "task_id": task.task_id,
                "owner": owner,
                "now": now,
                "lease_epoch": task.lease_epoch,
                "fencing_epoch": task.fencing_epoch,
                "lease_seconds_json": json.dumps(lease_seconds),
            },
        )
        if renewed is None:
            failed = await self._fail_expired(scope, task.task_id, now)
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

    async def _fail_expired(
        self, scope: CallerScope, task_id: UUID, now: datetime
    ) -> MemoryTask | None:
        return await self._one(
            FAIL_EXPIRED_TASK,
            scope_parameters(scope) | {"task_id": task_id, "now": now},
        )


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
