"""遗忘与导出任务的接受：同步 tombstone、任务落库、缓存失效与后台调度。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Protocol, runtime_checkable
from uuid import UUID, uuid4

from ars.domains.memory.application.access import MEMORY_ADMIN_SCOPE, MEMORY_SCOPE, require_scopes
from ars.domains.memory.application.item_history import ForgetContext, forget_item
from ars.domains.memory.application.task_execution import TaskRunner, task_event
from ars.domains.memory.application.unit_of_work import (
    AcceptedTask,
    CommandResult,
    IdempotentCommand,
    MemorySession,
    MemoryUnitOfWork,
    open_idempotency,
)
from ars.domains.memory.application.views import task_view
from ars.domains.memory.domain.enums import ExternalCleanup, SpaceStatus, TaskKind, TaskStatus
from ars.domains.memory.domain.errors import (
    ExportNotReady,
    SpaceNotActive,
    SpaceNotFound,
    SpaceUnavailable,
    StaleLease,
    TaskNotFound,
)
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.ports import Clock, ExternalCleanupPort, SearchCache
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.task_authorization import TaskAuthorizationBinding
from ars.domains.memory.domain.tasks import MemoryTask, validate_lease_seconds
from ars.kernel.events.models import digest

if TYPE_CHECKING:
    from ars.domains.memory.api.auth import MemoryPrincipal

TASK_DEADLINE = timedelta(hours=1)
SPACE_FORGET = "space_forget"


@runtime_checkable
class TaskScheduler(Protocol):
    def schedule(self, scope: CallerScope, task_id: UUID) -> None: ...


@dataclass(frozen=True, slots=True)
class _TaskSpec:
    kind: TaskKind
    space_id: str
    request_hash: str
    external_cleanup: ExternalCleanup
    max_items: int | None


def _queued_task(
    scope: CallerScope, principal: MemoryPrincipal, spec: _TaskSpec, *, now: datetime
) -> MemoryTask:
    return MemoryTask(
        caller=scope,
        space_id=spec.space_id,
        task_id=uuid4(),
        kind=spec.kind,
        status=TaskStatus.QUEUED,
        request_hash=spec.request_hash,
        owner_digest=principal.owner_digest,
        authz_context_hash=principal.authz_context_hash,
        attempt=0,
        deadline_at=now + TASK_DEADLINE,
        lease_owner=None,
        lease_epoch=0,
        fencing_epoch=0,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
        started_at=None,
        finished_at=None,
        external_cleanup=spec.external_cleanup,
        result_ref=None,
        error_code=None,
        max_items=spec.max_items,
        created_at=now,
        updated_at=now,
    )


def _task_binding(
    principal: MemoryPrincipal, task: MemoryTask, *, now: datetime
) -> TaskAuthorizationBinding:
    return TaskAuthorizationBinding.issue(
        subject=principal,
        space_id=task.space_id,
        task_id=task.task_id,
        created_at=now,
    )


class ConsolidationService:
    def __init__(
        self,
        *,
        uow: MemoryUnitOfWork,
        clock: Clock,
        cache: SearchCache,
        external: ExternalCleanupPort,
        scheduler: TaskScheduler | None = None,
    ) -> None:
        self._cache = cache
        self._scheduler = scheduler
        self._runner = TaskRunner(uow=uow, clock=clock, external=external)
        self._uow = uow
        self._clock = clock

    async def forget(
        self, principal: MemoryPrincipal, *, space_id: str, reason: str, idempotency_key: str
    ) -> AcceptedTask:
        """tombstone 与任务同事务提交；提交后立即失效缓存并调度后台清理。"""

        require_scopes(principal, MEMORY_SCOPE, MEMORY_ADMIN_SCOPE)
        accepted = await self._forget_transaction(principal, space_id, reason, idempotency_key)
        self._cache.invalidate_space(principal.caller, space_id)
        self._schedule(principal.caller, accepted.task.task_id)
        return accepted

    async def _forget_transaction(
        self, principal: MemoryPrincipal, space_id: str, reason: str, idempotency_key: str
    ) -> AcceptedTask:
        scope = principal.caller
        command = IdempotentCommand(
            operation="space.forget",
            idempotency_key=idempotency_key,
            request={"space_id": space_id, "reason": reason},
            principal_digest=principal.owner_digest,
            space_id=space_id,
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, command)
            if isinstance(opened, CommandResult):
                return AcceptedTask(
                    result=opened, task=await self._stored_task(tx, scope, opened.body)
                )
            task = await self._tombstone_space(tx, principal, space_id, reason)
            result = await opened.commit(
                CommandResult(status_code=202, body=task_view(task), replayed=False)
            )
            return AcceptedTask(result=result, task=task)

    async def _stored_task(
        self, tx: MemorySession, scope: CallerScope, body: Mapping[str, object]
    ) -> MemoryTask:
        task = await tx.tasks.get(scope, UUID(str(body["task_id"])))
        if task is None:
            raise TaskNotFound()
        return task

    async def _tombstone_space(
        self, tx: MemorySession, principal: MemoryPrincipal, space_id: str, reason: str
    ) -> MemoryTask:
        """每个 item 同步写 forget revision；空间置 forgotten；任务 queued 等待外部清理。"""

        scope = principal.caller
        space = await tx.spaces.get_for_update(scope, space_id)
        if space is None:
            raise SpaceNotFound()
        now = self._clock.now()
        if space.status is SpaceStatus.FORGOTTEN:
            task = await tx.tasks.latest_forget(scope, space_id)
            if task is None:
                raise SpaceUnavailable("forgotten space has no forget task")
            return task
        task = _queued_task(
            scope,
            principal,
            _TaskSpec(
                kind=TaskKind.FORGET,
                space_id=space_id,
                request_hash=digest({"space_id": space_id, "reason": reason}),
                external_cleanup=ExternalCleanup.PENDING_RECONCILIATION,
                max_items=None,
            ),
            now=now,
        )
        # 遗忘后同键重放不得读回已遗忘正文，既有导出产物也不可再下载：
        # 清除该空间的幂等响应与导出产物，再写入本次 forget 的记录。
        await tx.idempotency.delete_space(scope, space_id)
        await tx.exports.delete_space(scope, space_id)
        context = ForgetContext(reason=reason, reason_code=SPACE_FORGET, task_id=task.task_id)
        items = await tx.items.list_unforgotten_for_update(scope, space_id)
        for item in items:
            await forget_item(tx, principal, item, context, now=now)
        forgotten = replace(
            space,
            status=SpaceStatus.FORGOTTEN,
            forgotten_at=now,
            revision=space.revision + 1,
            updated_at=now,
        )
        await tx.spaces.update(forgotten, expected_revision=space.revision)
        await tx.tasks.insert(task)
        await tx.task_authorizations.insert(_task_binding(principal, task, now=now))
        await tx.events.append(
            memory_event(
                scope,
                space_id,
                "memory.space.forgotten",
                {
                    "space_id": space_id,
                    "revision": forgotten.revision,
                    "task_id": str(task.task_id),
                    "tombstoned_items": len(items),
                },
                occurred_at=now,
            )
        )
        await tx.events.append(task_event(scope, task, now))
        return task

    async def export(
        self, principal: MemoryPrincipal, *, space_id: str, max_items: int, idempotency_key: str
    ) -> AcceptedTask:
        require_scopes(principal, MEMORY_SCOPE, MEMORY_ADMIN_SCOPE)
        accepted = await self._export_transaction(principal, space_id, max_items, idempotency_key)
        self._schedule(principal.caller, accepted.task.task_id)
        return accepted

    async def _export_transaction(
        self,
        principal: MemoryPrincipal,
        space_id: str,
        max_items: int,
        idempotency_key: str,
    ) -> AcceptedTask:
        scope = principal.caller
        command = IdempotentCommand(
            operation="space.export",
            idempotency_key=idempotency_key,
            request={"space_id": space_id, "max_items": max_items},
            principal_digest=principal.owner_digest,
            space_id=space_id,
        )
        async with self._uow(scope) as tx:
            opened = await open_idempotency(tx, scope, command)
            if isinstance(opened, CommandResult):
                return AcceptedTask(
                    result=opened, task=await self._stored_task(tx, scope, opened.body)
                )
            space = await tx.spaces.get_for_update(scope, space_id)
            if space is None:
                raise SpaceNotFound()
            if space.status is not SpaceStatus.ACTIVE:
                raise SpaceNotActive()
            now = self._clock.now()
            task = _queued_task(
                scope,
                principal,
                _TaskSpec(
                    kind=TaskKind.EXPORT,
                    space_id=space_id,
                    request_hash=digest({"space_id": space_id, "max_items": max_items}),
                    external_cleanup=ExternalCleanup.NOT_REQUIRED,
                    max_items=max_items,
                ),
                now=now,
            )
            await tx.tasks.insert(task)
            await tx.task_authorizations.insert(_task_binding(principal, task, now=now))
            await tx.events.append(task_event(scope, task, now))
            result = await opened.commit(
                CommandResult(status_code=202, body=task_view(task), replayed=False)
            )
            return AcceptedTask(result=result, task=task)

    async def task(self, principal: MemoryPrincipal, task_id: UUID) -> dict[str, object] | None:
        """TaskView（§8）；跨 caller 由 RLS 不可见，返回 None。"""

        require_scopes(principal, MEMORY_SCOPE)
        async with self._uow(principal.caller) as tx:
            task = await tx.tasks.get(principal.caller, task_id)
        return task_view(task) if task is not None else None

    async def export_artifact(self, principal: MemoryPrincipal, task_id: UUID) -> dict[str, object]:
        """ExportDocument（§8）：产物含全部 revision 历史，与 revisions 审计同属 memory:admin。

        任务未成功、空间已遗忘或无产物均 ExportNotReady。
        """

        require_scopes(principal, MEMORY_SCOPE, MEMORY_ADMIN_SCOPE)
        async with self._uow(principal.caller) as tx:
            task = await tx.tasks.get(principal.caller, task_id)
            if task is None:
                raise TaskNotFound()
            if task.kind is not TaskKind.EXPORT or task.status is not TaskStatus.SUCCEEDED:
                raise ExportNotReady()
            space = await tx.spaces.get(principal.caller, task.space_id)
            if space is None or space.status is not SpaceStatus.ACTIVE:
                raise ExportNotReady()
            artifact = await tx.exports.get(principal.caller, task_id)
        if artifact is None:
            raise ExportNotReady()
        return dict(artifact.document)

    async def run_once(
        self, scope: CallerScope, task_id: UUID, *, owner: str, lease_seconds: int = 60
    ) -> MemoryTask | None:
        async with self._uow(scope) as tx:
            existing = await tx.tasks.get(scope, task_id)
            if existing is None:
                return None
            await tx.task_authorizations.require(scope, task_id)
        return await self._runner.run_once(scope, task_id, owner=owner, lease_seconds=lease_seconds)

    async def renew(
        self,
        scope: CallerScope,
        task: MemoryTask,
        *,
        owner: str,
        lease_seconds: int = 60,
    ) -> MemoryTask:
        lease_seconds = validate_lease_seconds(lease_seconds)
        async with self._uow(scope) as tx:
            await tx.task_authorizations.require(scope, task.task_id)
            renewed = await tx.tasks.renew(
                scope, task, owner=owner, now=self._clock.now, lease_seconds=lease_seconds
            )
            if renewed.status is TaskStatus.FAILED:
                await tx.events.append(task_event(scope, renewed, renewed.updated_at))
            else:
                return renewed
        raise StaleLease("memory task lease no longer matches this worker")

    async def run_pending(
        self, scope: CallerScope, space_id: str, *, owner: str, lease_seconds: int = 60
    ) -> int:
        async with self._uow(scope) as tx:
            tasks = await tx.tasks.list_reconcilable(scope, space_id)
            for task in tasks:
                await tx.task_authorizations.require(scope, task.task_id)
        return await self._runner.run_pending(
            scope, space_id, owner=owner, lease_seconds=lease_seconds
        )

    def _schedule(self, scope: CallerScope, task_id: UUID) -> None:
        if self._scheduler is not None:
            self._scheduler.schedule(scope, task_id)
