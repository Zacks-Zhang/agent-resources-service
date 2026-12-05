"""清理任务执行：事务内删派生索引，事务外删对象；失败进入对账且永不恢复可见性。"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import replace
from uuid import UUID

from ars.domains.knowledge.application.tasks import task_event
from ars.domains.knowledge.application.unit_of_work import KnowledgeUnitOfWork
from ars.domains.knowledge.application.worker_support import (
    RESULT_PREFIX,
    Failure,
    ensure_owned,
    stage_update,
    terminal,
)
from ars.domains.knowledge.domain.enums import CleanupStatus, StageName, StageStatus
from ars.domains.knowledge.domain.events import document_aggregate, knowledge_event
from ars.domains.knowledge.domain.ports import Clock, ObjectStore
from ars.domains.knowledge.domain.scope import CallerScope
from ars.domains.knowledge.domain.tasks import KnowledgeTask, StageProgress

__all__ = ["CleanupRunner", "FailHandler"]

FailHandler = Callable[[CallerScope, KnowledgeTask, str, Failure], Awaitable[KnowledgeTask]]


class CleanupRunner:
    def __init__(self, *, uow: KnowledgeUnitOfWork, clock: Clock, objects: ObjectStore) -> None:
        self._uow = uow
        self._clock = clock
        self._objects = objects

    async def run(
        self, scope: CallerScope, claimed: KnowledgeTask, owner: str, fail: FailHandler
    ) -> KnowledgeTask:
        """逐个文档清理；任一对象删除失败即以 object_cleanup_failed 结束任务。"""

        total = len(claimed.document_ids)
        for position, document_id in enumerate(claimed.document_ids):
            if not await self._cleanup_document(scope, claimed, owner, document_id, position):
                return await fail(
                    scope,
                    claimed,
                    owner,
                    Failure(StageName.INDEX, "object_cleanup_failed", document_id),
                )
        now = self._clock.now()
        indexed = stage_update(
            claimed,
            StageProgress(StageName.INDEX, StageStatus.SUCCEEDED, processed=total, total=total),
            now=now,
        )
        finished_stages = stage_update(
            indexed, StageProgress(StageName.PUBLISH, StageStatus.SUCCEEDED), now=now
        )
        async with self._uow(scope) as tx:
            ensure_owned(await tx.tasks.get(scope, claimed.task_id), claimed, owner)
            finished = terminal(
                finished_stages,
                now=now,
                result_ref=f"{RESULT_PREFIX}/{claimed.task_id}/result?cleaned={total}",
                error_code=None,
            )
            await tx.tasks.save(scope, finished, owner=owner)
            await tx.events.append(task_event(scope, finished, now))
        return finished

    async def _cleanup_document(
        self,
        scope: CallerScope,
        claimed: KnowledgeTask,
        owner: str,
        document_id: UUID,
        position: int,
    ) -> bool:
        now = self._clock.now()
        running = stage_update(
            claimed,
            StageProgress(
                StageName.INDEX,
                StageStatus.RUNNING,
                processed=position,
                total=len(claimed.document_ids),
            ),
            now=now,
        )
        async with self._uow(scope) as tx:
            ensure_owned(await tx.tasks.get(scope, claimed.task_id), claimed, owner)
            await tx.chunks.delete_for_documents(scope, (document_id,), index_revision=None)
            keys = tuple(
                version.object_key
                for version in await tx.documents.list_versions(scope, document_id)
            )
            await tx.tasks.save(scope, running, owner=owner)
        failure = await self._delete_objects(keys)
        return await self._confirm_cleanup(scope, claimed, owner, document_id, failure)

    async def _confirm_cleanup(
        self,
        scope: CallerScope,
        claimed: KnowledgeTask,
        owner: str,
        document_id: UUID,
        failure: str | None,
    ) -> bool:
        """持文档行锁写回清理结果：成功 confirmed，失败 reconcile_required 并发事件。"""

        now = self._clock.now()
        async with self._uow(scope) as tx:
            ensure_owned(await tx.tasks.get(scope, claimed.task_id), claimed, owner)
            document = await tx.documents.get_for_update(scope, document_id)
            if document is None:
                raise ValueError("cleanup task references a missing document")
            confirmed = failure is None
            updated = replace(
                document,
                cleanup_status=(
                    CleanupStatus.CONFIRMED if confirmed else CleanupStatus.RECONCILE_REQUIRED
                ),
                revision=document.revision + 1,
                updated_at=now,
            )
            await tx.documents.update(updated, expected_revision=document.revision)
            payload: dict[str, object] = {
                "document_id": str(document_id),
                "revision": updated.revision,
            }
            if failure is not None:
                payload["error_code"] = failure
            await tx.events.append(
                knowledge_event(
                    scope,
                    document_aggregate(str(document_id)),
                    (
                        "knowledge.document.cleanup_confirmed"
                        if confirmed
                        else "knowledge.document.cleanup_reconcile_required"
                    ),
                    payload,
                    occurred_at=now,
                )
            )
        return confirmed

    async def _delete_objects(self, keys: tuple[str, ...]) -> str | None:
        """not_found 视为成功；任何异常都进入对账，由后续重试处理。"""

        for key in keys:
            try:
                await self._objects.delete(key=key)
            except Exception:
                return "object_cleanup_failed"
        return None
