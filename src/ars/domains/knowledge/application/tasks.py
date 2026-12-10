"""知识任务公共逻辑：排队实体、事件、Location、tombstone 清理排队、读取与重试。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Protocol, runtime_checkable
from uuid import UUID, uuid4

from ars.domains.knowledge.application.access import KNOWLEDGE_SCOPE, require_scopes
from ars.domains.knowledge.application.task_views import task_view
from ars.domains.knowledge.application.unit_of_work import (
    AcceptedTask,
    CommandResult,
    IdempotentCommand,
    KnowledgeSession,
    KnowledgeUnitOfWork,
    open_idempotency,
)
from ars.domains.knowledge.domain.enums import (
    CleanupStatus,
    DocumentStatus,
    TaskKind,
    TaskStatus,
)
from ars.domains.knowledge.domain.errors import TaskNotFound, TaskNotRetryable
from ars.domains.knowledge.domain.events import (
    document_aggregate,
    knowledge_event,
    task_aggregate,
)
from ars.domains.knowledge.domain.models import Document, KnowledgeBase
from ars.domains.knowledge.domain.ports import Clock
from ars.domains.knowledge.domain.scope import CallerScope
from ars.domains.knowledge.domain.tasks import KnowledgeTask, initial_stages
from ars.kernel.events.models import EventDraft, digest

if TYPE_CHECKING:
    from ars.domains.knowledge.api.auth import KnowledgePrincipal

__all__ = [
    "TASK_DEADLINE",
    "CleanupRequest",
    "TaskScheduler",
    "TaskService",
    "TaskSpec",
    "document_cleanup",
    "queued_task",
    "task_event",
    "task_location",
]

TASK_DEADLINE = timedelta(hours=1)


@dataclass(frozen=True, slots=True)
class TaskSpec:
    """排队任务的完整身份：所属 KB、类型、覆盖文档、目标 index revision 与请求指纹。"""

    kb_id: UUID
    kind: TaskKind
    document_ids: tuple[UUID, ...]
    index_revision: int | None
    request_hash: str
    now: datetime


@dataclass(frozen=True, slots=True)
class CleanupRequest:
    """tombstone 请求：已持锁的 KB、待删除文档与时间戳。"""

    kb: KnowledgeBase
    documents: tuple[Document, ...]
    now: datetime


@runtime_checkable
class TaskScheduler(Protocol):
    def schedule(self, scope: CallerScope, task_id: UUID) -> None: ...


def task_location(scope: CallerScope, task_id: UUID) -> str:
    return f"/api/v1/callers/{scope.caller_id}/knowledge/tasks/{task_id}"


def queued_task(
    scope: CallerScope, principal: KnowledgePrincipal, *, spec: TaskSpec
) -> KnowledgeTask:
    return KnowledgeTask(
        caller=scope,
        kb_id=spec.kb_id,
        task_id=uuid4(),
        kind=spec.kind,
        document_ids=spec.document_ids,
        index_revision=spec.index_revision,
        status=TaskStatus.QUEUED,
        request_hash=spec.request_hash,
        owner_digest=principal.owner_digest,
        authz_context_hash=principal.authz_context_hash,
        attempt=0,
        deadline_at=spec.now + TASK_DEADLINE,
        lease_owner=None,
        lease_epoch=0,
        fencing_epoch=0,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
        started_at=None,
        finished_at=None,
        stages=initial_stages(spec.kind),
        failed_documents=(),
        basis_points=0,
        result_ref=None,
        error_code=None,
        created_at=spec.now,
        updated_at=spec.now,
    )


def task_event(
    scope: CallerScope,
    task: KnowledgeTask,
    now: datetime,
    *,
    extra: Mapping[str, object] | None = None,
) -> EventDraft:
    """任务状态事件：payload 只含标识、状态、attempt 与进度，不含任何正文。"""

    payload: dict[str, object] = {
        "task_id": str(task.task_id),
        "kb_id": str(task.kb_id),
        "kind": task.kind.value,
        "status": task.status.value,
        "attempt": task.attempt,
        "basis_points": task.basis_points,
    }
    if task.index_revision is not None:
        payload["index_revision"] = task.index_revision
    if extra is not None:
        payload.update(extra)
    return knowledge_event(
        scope,
        task_aggregate(str(task.task_id)),
        f"knowledge.task.{task.status.value}",
        payload,
        occurred_at=now,
    )


class TaskService:
    def __init__(self, *, uow: KnowledgeUnitOfWork, clock: Clock, scheduler: TaskScheduler) -> None:
        self._uow = uow
        self._clock = clock
        self._scheduler = scheduler

    async def get(self, principal: KnowledgePrincipal, task_id: UUID) -> dict[str, object]:
        require_scopes(principal, KNOWLEDGE_SCOPE)
        async with self._uow(principal.caller) as tx:
            task = await tx.tasks.get(principal.caller, task_id)
        if task is None:
            raise TaskNotFound()
        return task_view(task)

    async def retry(
        self, principal: KnowledgePrincipal, task_id: UUID, *, idempotency_key: str
    ) -> AcceptedTask:
        """只有 failed 任务可重试；重试创建新任务（同 kind、文档与 index revision）并调度。"""

        require_scopes(principal, KNOWLEDGE_SCOPE)
        scope = principal.caller
        command = IdempotentCommand(
            operation="retry_task",
            idempotency_key=idempotency_key,
            request={"task_id": str(task_id)},
            principal_digest=principal.owner_digest,
        )
        now = self._clock.now()
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, command)
            if isinstance(opened, CommandResult):
                return AcceptedTask(result=opened, task_id=UUID(str(opened.body["task_id"])))
            task = await tx.tasks.get(scope, task_id)
            if task is None:
                raise TaskNotFound()
            if task.status is not TaskStatus.FAILED:
                raise TaskNotRetryable(details={"status": task.status.value})
            retry = queued_task(
                scope,
                principal,
                spec=TaskSpec(
                    kb_id=task.kb_id,
                    kind=task.kind,
                    document_ids=task.document_ids,
                    index_revision=task.index_revision,
                    request_hash=task.request_hash,
                    now=now,
                ),
            )
            await tx.tasks.insert(retry)
            await tx.events.append(task_event(scope, retry, now))
            result = await opened.commit(CommandResult(202, task_view(retry), False))
        self._scheduler.schedule(scope, retry.task_id)
        return AcceptedTask(result=result, task_id=retry.task_id)


async def document_cleanup(
    tx: KnowledgeSession,
    scope: CallerScope,
    principal: KnowledgePrincipal,
    *,
    request: CleanupRequest,
) -> tuple[KnowledgeTask | None, tuple[Document, ...]]:
    """tombstone 全部给定文档并排队一个覆盖它们的清理任务；没有文档时无需任务。

    调用方必须已持有 KB 行锁；每个文档的删除事件与幂等副本清理、任务排队都在本事务内。
    """

    documents = request.documents
    now = request.now
    document_ids = tuple(document.document_id for document in documents)
    updated_documents: list[Document] = []
    for document in documents:
        if document.status is DocumentStatus.DELETED:
            updated_documents.append(document)
            continue
        deleted = replace(
            document,
            status=DocumentStatus.DELETED,
            cleanup_status=CleanupStatus.PENDING,
            tombstoned_at=now,
            revision=document.revision + 1,
            updated_at=now,
        )
        updated_documents.append(deleted)
        await tx.documents.update(deleted, expected_revision=document.revision)
        await tx.events.append(
            knowledge_event(
                scope,
                document_aggregate(str(document.document_id)),
                "knowledge.document.deleted",
                {
                    "document_id": str(document.document_id),
                    "kb_id": str(request.kb.kb_id),
                    "revision": deleted.revision,
                },
                occurred_at=now,
            )
        )
    await tx.idempotency.delete_for_documents(scope, document_ids)
    if not document_ids:
        return None, tuple(updated_documents)
    task = queued_task(
        scope,
        principal,
        spec=TaskSpec(
            kb_id=request.kb.kb_id,
            kind=TaskKind.CLEANUP,
            document_ids=document_ids,
            index_revision=None,
            request_hash=digest(
                {"kind": "cleanup", "document_ids": [str(item) for item in document_ids]}
            ),
            now=now,
        ),
    )
    await tx.tasks.insert(task)
    await tx.events.append(task_event(scope, task, now))
    return task, tuple(updated_documents)
