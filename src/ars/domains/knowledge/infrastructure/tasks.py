"""KnowledgeTask 仓储：进度以 progress jsonb 持久化，claim/save 都以 lease 与 fencing 为条件。"""

from __future__ import annotations

import json
from datetime import datetime
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.knowledge.domain.errors import StaleLease
from ars.domains.knowledge.domain.scope import CallerScope
from ars.domains.knowledge.domain.tasks import KnowledgeTask

from ._rows import task_from_row
from ._session import row_count, scope_parameters
from ._sql_runtime import CLAIM_TASK, INSERT_TASK, SAVE_TASK, TASK_BY_ID


class PostgresTaskRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def insert(self, task: KnowledgeTask) -> None:
        await self._session.execute(text(INSERT_TASK), _lease_parameters(task) | _identity(task))

    async def get(self, scope: CallerScope, task_id: UUID) -> KnowledgeTask | None:
        row = (
            (
                await self._session.execute(
                    text(TASK_BY_ID), scope_parameters(scope) | {"task_id": task_id}
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else task_from_row(row)

    async def claim(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        owner: str,
        now: datetime,
        lease_seconds: int = 60,
    ) -> KnowledgeTask | None:
        """queued 或 lease 已过期的 running 任务可被接管；接管使 fencing_epoch 递增。"""

        row = (
            (
                await self._session.execute(
                    text(CLAIM_TASK),
                    scope_parameters(scope)
                    | {
                        "task_id": task_id,
                        "owner": owner,
                        "now": now,
                        "lease_seconds": lease_seconds,
                    },
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else task_from_row(row)

    async def save(self, scope: CallerScope, task: KnowledgeTask, *, owner: str) -> None:
        """进度与终态的唯一写入点；lease/fencing 不匹配即 0 行，抛 StaleLease。"""

        if task.caller != scope:
            raise ValueError("task caller does not match the session scope")
        result = await self._session.execute(
            text(SAVE_TASK),
            _lease_parameters(task)
            | scope_parameters(scope)
            | {
                "task_id": task.task_id,
                "owner": owner,
                "expected_lease_epoch": task.lease_epoch,
                "expected_fencing_epoch": task.fencing_epoch,
            },
        )
        if row_count(result) != 1:
            raise StaleLease("knowledge task lease no longer matches this worker")


def _identity(task: KnowledgeTask) -> dict[str, object]:
    return scope_parameters(task.caller) | {
        "kb_id": task.kb_id,
        "task_id": task.task_id,
        "kind": task.kind.value,
        "document_ids": list(task.document_ids),
        "index_revision": task.index_revision,
        "request_hash": task.request_hash,
        "owner_digest": task.owner_digest,
        "authz_context_hash": task.authz_context_hash,
        "attempt": task.attempt,
        "deadline_at": task.deadline_at,
        "created_at": task.created_at,
    }


def _lease_parameters(task: KnowledgeTask) -> dict[str, object]:
    return {
        "status": task.status.value,
        "progress": json.dumps(task.progress_mapping(), sort_keys=True),
        "lease_owner": task.lease_owner,
        "lease_epoch": task.lease_epoch,
        "fencing_epoch": task.fencing_epoch,
        "acquired_at": task.acquired_at,
        "lease_expires_at": task.lease_expires_at,
        "heartbeat_at": task.heartbeat_at,
        "started_at": task.started_at,
        "finished_at": task.finished_at,
        "result_ref": task.result_ref,
        "error_code": task.error_code,
        "updated_at": task.updated_at,
    }
