"""后台任务执行：租约认领、forget 外部清理、有界导出与持续对账。"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import cast
from uuid import UUID

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.memory.application.unit_of_work import MemorySession, MemoryUnitOfWork
from ars.domains.memory.application.views import ExportEntry, export_document
from ars.domains.memory.domain.enums import (
    ExternalCleanup,
    SpaceStatus,
    TaskKind,
    TaskStatus,
)
from ars.domains.memory.domain.errors import StaleLease
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.models import MemorySpace
from ars.domains.memory.domain.ports import Clock, ExternalCleanupPort
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.tasks import (
    ExportArtifact,
    MemoryTask,
    validate_lease_seconds,
)
from ars.kernel.events.models import EventDraft

EXPORT_LIMIT_BYTES = 1_048_576


@dataclass(frozen=True, slots=True)
class _Outcome:
    status: TaskStatus
    external_cleanup: ExternalCleanup
    result_ref: str | None = None
    error_code: str | None = None
    artifact: ExportArtifact | None = None


def task_location(scope: CallerScope, task_id: UUID) -> str:
    return f"/api/v1/callers/{scope.caller_id}/memory/tasks/{task_id}"


def task_event(
    scope: CallerScope, task: MemoryTask, now: datetime, extra: dict[str, object] | None = None
) -> EventDraft:
    payload: dict[str, object] = {
        "task_id": str(task.task_id),
        "space_id": task.space_id,
        "kind": task.kind.value,
        "status": task.status.value,
        "external_cleanup": task.external_cleanup.value,
    }
    if extra is not None:
        payload.update(extra)
    return memory_event(scope, task.space_id, "memory.task.updated", payload, occurred_at=now)


async def _lock_task_space(tx: MemorySession, scope: CallerScope, space_id: str) -> MemorySpace:
    """task.updated 以 space 为聚合：追加事件前持聚合行锁，避免并发 MAX+1 分配冲突。"""

    # 任务行受外键保护，其 space 必然存在。
    return cast(MemorySpace, await tx.spaces.get_for_update(scope, space_id))


def _limit_exceeded() -> _Outcome:
    return _Outcome(
        status=TaskStatus.FAILED,
        external_cleanup=ExternalCleanup.NOT_REQUIRED,
        error_code="export_limit_exceeded",
    )


def _finished(task: MemoryTask, outcome: _Outcome, now: datetime) -> MemoryTask:
    return replace(
        task,
        status=outcome.status,
        external_cleanup=outcome.external_cleanup,
        result_ref=outcome.result_ref,
        error_code=outcome.error_code,
        finished_at=now,
        updated_at=now,
        lease_owner=None,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
    )


class TaskRunner:
    def __init__(
        self, *, uow: MemoryUnitOfWork, clock: Clock, external: ExternalCleanupPort
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._external = external

    async def run_once(
        self, scope: CallerScope, task_id: UUID, *, owner: str, lease_seconds: int = 60
    ) -> MemoryTask | None:
        """事务 1 认领租约，认领失败返回 None；外部 provider 调用不持有行锁，最后按租约写回。"""

        lease_seconds = validate_lease_seconds(lease_seconds)
        now = self._clock.now()
        async with self._uow(scope) as tx:
            claimed = await tx.tasks.claim(
                scope, task_id, owner=owner, now=now, lease_seconds=lease_seconds
            )
            if claimed is not None and claimed.status is TaskStatus.FAILED:
                await tx.events.append(task_event(scope, claimed, now))
                return None
        if claimed is None:
            return None
        try:
            if claimed.kind is TaskKind.FORGET:
                outcome = await self._forget_outcome(scope, claimed)
            else:
                outcome = await self._export_outcome(scope, claimed)
        except Exception:
            outcome = _Outcome(
                status=TaskStatus.FAILED,
                external_cleanup=claimed.external_cleanup,
                error_code=f"{claimed.kind.value}_failed",
            )
        return await self._finish(scope, claimed, owner, outcome)

    async def _forget_outcome(self, scope: CallerScope, task: MemoryTask) -> _Outcome:
        outcome = await self._external.forget(scope, space_id=task.space_id, item_ids=())
        return _Outcome(
            status=TaskStatus.SUCCEEDED,
            external_cleanup=outcome,
            result_ref=f"ars://memory/forget/{task.task_id}",
        )

    async def _export_outcome(self, scope: CallerScope, task: MemoryTask) -> _Outcome:
        """超过条数或 1 MiB 上限即失败且不写 artifact；否则写入完整当前视图。"""

        now = self._clock.now()
        async with self._uow(scope) as tx:
            items = await tx.items.list_unforgotten_for_update(scope, task.space_id)
            if task.max_items is None or len(items) > task.max_items:
                return _limit_exceeded()
            item_ids = tuple(item.item_id for item in items)
            provenance = await tx.items.provenance_for_items(scope, item_ids)
            revisions = await tx.revisions.revisions_for_items(scope, item_ids)
            entries = [
                ExportEntry(
                    item,
                    provenance.get(item.item_id, ()),
                    revisions.get(item.item_id, ()),
                )
                for item in items
            ]
            document = export_document(task.space_id, generated_at=now, entries=entries)
            byte_size = len(canonical_bytes(document))
        if byte_size > EXPORT_LIMIT_BYTES:
            return _limit_exceeded()
        return _Outcome(
            status=TaskStatus.SUCCEEDED,
            external_cleanup=ExternalCleanup.NOT_REQUIRED,
            result_ref=f"{task_location(scope, task.task_id)}/export",
            artifact=ExportArtifact(
                caller=scope,
                space_id=task.space_id,
                task_id=task.task_id,
                document=document,
                byte_size=byte_size,
                created_at=now,
            ),
        )

    async def _finish(
        self, scope: CallerScope, task: MemoryTask, owner: str, outcome: _Outcome
    ) -> MemoryTask:
        """按 (owner, lease_epoch, fencing_epoch) 条件写回；租约失配抛 StaleLease。"""

        async with self._uow(scope) as tx:
            space = await _lock_task_space(tx, scope, task.space_id)
            now = self._clock.now()
            finished = _finished(task, outcome, now)
            if outcome.artifact is not None and space.status is not SpaceStatus.ACTIVE:
                # 读取 items 与写入产物之间空间可能已被遗忘：持锁复核后不得落地含正文的产物。
                outcome = _Outcome(
                    status=TaskStatus.FAILED,
                    external_cleanup=outcome.external_cleanup,
                    error_code="space_not_active",
                )
                finished = _finished(task, outcome, now)
            failed = await tx.tasks.finish(scope, finished, owner=owner)
            if failed is not None:
                await tx.events.append(task_event(scope, failed, now))
            else:
                if outcome.artifact is not None:
                    await tx.exports.insert(outcome.artifact)
                await tx.events.append(task_event(scope, finished, now))
        if failed is not None:
            raise StaleLease("memory task lease no longer matches this worker")
        return finished

    async def run_pending(
        self, scope: CallerScope, space_id: str, *, owner: str, lease_seconds: int = 60
    ) -> int:
        """claim 独立 reconciliation lease 后调用 provider；外部调用期间不持事务锁。"""

        lease_seconds = validate_lease_seconds(lease_seconds)
        async with self._uow(scope) as tx:
            tasks = await tx.tasks.list_reconcilable(scope, space_id)
        processed = 0
        stale: StaleLease | None = None
        for task in tasks:
            now = self._clock.now()
            async with self._uow(scope) as tx:
                lease = await tx.tasks.claim_reconciliation(
                    scope, task.task_id, owner=owner, now=now, lease_seconds=lease_seconds
                )
            if lease is None:
                continue
            processed += 1
            outcome = await self._external.forget(scope, space_id=task.space_id, item_ids=())
            try:
                async with self._uow(scope) as tx:
                    await _lock_task_space(tx, scope, lease.space_id)
                    now = self._clock.now()
                    reconciled = await tx.tasks.finish_reconciliation(
                        scope, lease, owner=owner, now=now, external_cleanup=outcome
                    )
                    await tx.events.append(
                        task_event(scope, reconciled, now, {"reconciled_by": owner})
                    )
            except StaleLease as error:
                stale = error
        if stale is not None:
            raise stale
        return processed
