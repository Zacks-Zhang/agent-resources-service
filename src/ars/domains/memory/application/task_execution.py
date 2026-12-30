"""后台任务执行：租约认领、forget 外部清理、有界导出与持续对账。"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, cast
from uuid import UUID

from ars.contracts.canonicalization import canonical_bytes
from ars.domains.memory.application.task_authorization import (
    TaskAuthorizationContext,
    TaskAuthorizationDependency,
    TaskAuthorizationPrincipal,
    TaskAuthorizer,
    validate_task_binding,
)
from ars.domains.memory.application.unit_of_work import MemorySession, MemoryUnitOfWork
from ars.domains.memory.application.views import ExportEntry, export_document
from ars.domains.memory.domain.enums import (
    ExternalCleanup,
    SpaceStatus,
    TaskKind,
    TaskStatus,
)
from ars.domains.memory.domain.errors import (
    StaleLease,
    TaskAuthorizationDenied,
    TaskAuthorizationUnavailable,
)
from ars.domains.memory.domain.events import memory_event
from ars.domains.memory.domain.models import MemorySpace
from ars.domains.memory.domain.ports import Clock, ExternalCleanupPort
from ars.domains.memory.domain.scope import CallerScope
from ars.domains.memory.domain.task_authorization import (
    TaskAuthorizationBinding,
    TaskAuthorizationBindingError,
)
from ars.domains.memory.domain.tasks import (
    ExportArtifact,
    MemoryTask,
    validate_lease_seconds,
)
from ars.kernel.events.models import EventDraft

EXPORT_LIMIT_BYTES = 1_048_576
AUTHORIZATION_CONTEXT_LIMIT, _AUTHORIZER_OMITTED = 1024, object()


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
    # fmt: off
    def __init__(
        self, *, uow: MemoryUnitOfWork, clock: Clock, external: ExternalCleanupPort,
        authorizer: Any = _AUTHORIZER_OMITTED
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._external = external
        self._authorization_dependency: TaskAuthorizationDependency | None = None
        if isinstance(external, TaskAuthorizationDependency):
            self._authorization_dependency = external
            external_authorizer, self._authorization_contexts = (
                external.resolve_task_authorization())
            if authorizer is _AUTHORIZER_OMITTED:
                self._authorizer = external_authorizer
            else:
                self._authorizer = None if authorizer is None else cast(TaskAuthorizer, authorizer)
        else:
            self._authorizer = None if authorizer is _AUTHORIZER_OMITTED else cast(
                TaskAuthorizer, authorizer)
            self._authorization_contexts = {}
    def register_authorization_context(self, task_id: UUID,
                                       principal: TaskAuthorizationPrincipal) -> None:
        c = TaskAuthorizationContext.from_principal(principal)
        if self._authorization_contexts.get(task_id, c).owner_digest == c.owner_digest:
            self._remember_context(task_id, c)
    def _remember_context(self, task_id: UUID, context: TaskAuthorizationContext) -> None:
        contexts = self._authorization_contexts
        contexts.pop(task_id, None)
        while len(contexts) >= AUTHORIZATION_CONTEXT_LIMIT:
            contexts.pop(next(iter(contexts)))
        contexts[task_id] = context

    async def _authorize(self, *, task: MemoryTask, binding: TaskAuthorizationBinding,
        context: TaskAuthorizationContext | None, now: datetime | None = None) -> None:
        if self._authorizer is None or context is None:
            raise TaskAuthorizationUnavailable()
        current = self._clock.now() if now is None else now
        try:
            validate_task_binding(task=task, binding=binding, context=context, now=current)
            await self._authorizer.authorize(task=task, binding=binding, context=context,
                                             now=current)
        except (TaskAuthorizationDenied, TaskAuthorizationUnavailable):
            raise
        except Exception:
            raise TaskAuthorizationUnavailable() from None

    def _release_context_if_done(self, task: MemoryTask) -> None:
        reconcilable = task.kind is TaskKind.FORGET and task.external_cleanup in (
            ExternalCleanup.PENDING_RECONCILIATION, ExternalCleanup.UNCONFIRMED)
        if not reconcilable:
            self._authorization_contexts.pop(task.task_id, None)

    def _authorization_failure(self, cleanup: ExternalCleanup) -> _Outcome:
        return _Outcome(TaskStatus.FAILED, cleanup, error_code=TaskAuthorizationDenied.code)

    def _context_for(self, task_id: UUID, binding: TaskAuthorizationBinding
                     ) -> TaskAuthorizationContext | None:
        context = self._authorization_contexts.get(task_id)
        dependency = self._authorization_dependency
        if context is None and dependency is not None:
            context = dependency.resolve_context(task_id, binding)
            if context is not None:
                self._remember_context(task_id, context)
        return context

    async def _prepare_execution(self, scope: CallerScope, task_id: UUID) -> (
            tuple[MemoryTask, TaskAuthorizationBinding, TaskAuthorizationContext | None] | None):
        async with self._uow(scope) as tx:
            task = await tx.tasks.get(scope, task_id)
            if task is None:
                self._authorization_contexts.pop(task_id, None)
                return None
            if task.status in (TaskStatus.SUCCEEDED, TaskStatus.FAILED):
                self._release_context_if_done(task)
                return None
            binding = await tx.task_authorizations.require(scope, task_id)
        context = self._context_for(task_id, binding)
        now = self._clock.now()
        if task.deadline_at > now:
            if self._authorizer is None or context is None:
                raise TaskAuthorizationUnavailable()
            validate_task_binding(task=task, binding=binding, context=context)
        return task, binding, context

    async def _check_before_work(self, scope: CallerScope, task: MemoryTask, owner: str,
                                 binding: TaskAuthorizationBinding,
                                 context: TaskAuthorizationContext | None) -> MemoryTask | None:
        authorization = (binding, context)
        for _ in range(2):
            try:
                await self._authorize(task=task, binding=binding, context=context)
            except TaskAuthorizationDenied:
                return await self._finish(scope, task, owner,
                                           self._authorization_failure(task.external_cleanup),
                                           authorization=authorization)
        return None

    async def run_once(
        self, scope: CallerScope, task_id: UUID, *, owner: str, lease_seconds: int = 60
    ) -> MemoryTask | None:
        """事务 1 认领租约，认领失败返回 None；外部 provider 调用不持有行锁，最后按租约写回。"""

        lease_seconds = validate_lease_seconds(lease_seconds)
        prepared = await self._prepare_execution(scope, task_id)
        if prepared is None:
            return None
        _, binding, context = prepared
        async with self._uow(scope) as tx:
            claimed = await tx.tasks.claim(
                scope, task_id, owner=owner, now=self._clock.now, lease_seconds=lease_seconds
            )
            if claimed is not None and claimed.status is TaskStatus.FAILED:
                await tx.events.append(task_event(scope, claimed, claimed.updated_at))
                self._release_context_if_done(claimed)
                return None
        if claimed is None:
            return None
        failed_authorization = await self._check_before_work(
            scope, claimed, owner, binding, context)
        if failed_authorization is not None:
            return failed_authorization
        authorization = (binding, context)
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
        return await self._finish(scope, claimed, owner, outcome, authorization=authorization)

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

    async def _finish(self, scope: CallerScope, task: MemoryTask, owner: str, outcome: _Outcome,
                      *, authorization: tuple[TaskAuthorizationBinding,
                                              TaskAuthorizationContext | None] | None = None
                      ) -> MemoryTask:
        """按 (owner, lease_epoch, fencing_epoch) 条件写回；租约失配抛 StaleLease。"""

        if outcome.status is TaskStatus.SUCCEEDED:
            if authorization is None:
                raise TaskAuthorizationUnavailable()
            try:
                binding, context = authorization
                await self._authorize(task=task, binding=binding, context=context,
                                      now=self._clock.now())
            except TaskAuthorizationDenied:
                outcome = self._authorization_failure(outcome.external_cleanup)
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
            try:
                failed = await tx.tasks.finish(scope, finished, owner=owner)
            except StaleLease:
                self._authorization_contexts.pop(task.task_id, None)
                raise
            if failed is not None:
                await tx.events.append(task_event(scope, failed, now))
            else:
                if outcome.artifact is not None:
                    await tx.exports.insert(outcome.artifact)
                await tx.events.append(task_event(scope, finished, now))
        if failed is not None:
            self._authorization_contexts.pop(task.task_id, None)
            raise StaleLease("memory task lease no longer matches this worker")
        self._release_context_if_done(finished)
        return finished

    async def run_pending(
        self, scope: CallerScope, space_id: str, *, owner: str, lease_seconds: int = 60
    ) -> int:
        """claim 独立 reconciliation lease 后调用 provider；外部调用期间不持事务锁。"""

        lease_seconds = validate_lease_seconds(lease_seconds)
        async with self._uow(scope) as tx:
            tasks = await tx.tasks.list_reconcilable(scope, space_id)
        processed = 0
        failure: Exception | None = None
        for task in tasks:
            try:
                clock = self._clock.now
                async with self._uow(scope) as tx:
                    lease = await tx.tasks.claim_reconciliation(
                        scope, task.task_id, owner=owner, now=clock, lease_seconds=lease_seconds
                    )
                    if lease is None:
                        continue
                    binding = await tx.task_authorizations.require(scope, task.task_id)
                context = self._context_for(task.task_id, binding)
                processed += 1
                for _ in range(2):
                    await self._authorize(task=task, binding=binding, context=context)
                outcome = await self._external.forget(scope, space_id=task.space_id, item_ids=())
                await self._authorize(task=task, binding=binding, context=context,
                                      now=self._clock.now())
                async with self._uow(scope) as tx:
                    await _lock_task_space(tx, scope, lease.space_id)
                    now = self._clock.now()
                    reconciled = await tx.tasks.finish_reconciliation(
                        scope, lease, owner=owner, now=now, external_cleanup=outcome
                    )
                    event = task_event(scope, reconciled, now, {"reconciled_by": owner})
                    await tx.events.append(event)
            except (TaskAuthorizationBindingError, TaskAuthorizationDenied,
                    TaskAuthorizationUnavailable, StaleLease) as error:
                if failure is None or (isinstance(error, StaleLease)
                                       and not isinstance(failure, StaleLease)):
                    failure = error
                continue
            self._release_context_if_done(reconciled)
        if failure is not None:
            raise failure
        return processed
    # fmt: on
