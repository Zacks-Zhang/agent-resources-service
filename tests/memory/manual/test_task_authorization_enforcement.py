from __future__ import annotations

# fmt: off
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.support import (
    CALLER_A,
    NOW,
    ItemSeed,
    MemoryStack,
    ScriptedTaskAuthorizer,
    actor_principal,
    build_stack,
    caller_only_principal,
    count_rows,
    db,
    make_identity,
    query_scalar,
    read_events,
    seed_items,
)

from ars.domains.memory.application.task_authorization import (
    KernelTaskAuthorizer,
    TaskAuthorizationContext,
    validate_task_binding,
)
from ars.domains.memory.application.task_execution import TaskRunner, _Outcome
from ars.domains.memory.domain import ExternalCleanup, TaskStatus
from ars.domains.memory.domain.errors import TaskAuthorizationDenied, TaskAuthorizationUnavailable
from ars.domains.memory.domain.task_authorization import TaskAuthorizationBinding
from ars.domains.memory.domain.tasks import MemoryTask
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork
from ars.domains.memory.infrastructure.exports import PostgresExportRepository
from ars.domains.memory.infrastructure.items import PostgresItemRepository
from ars.domains.memory.providers.external import NoExternalMemoryProvider
from ars.kernel.identity.fence import (
    CONTRACT_SCHEMA_VERSION,
    FenceDecision,
    FenceRejected,
    FenceRequirement,
    FenceSnapshot,
    FenceUnavailable,
)

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]
SPACE = "space-auth-enforcement"
TWO, THREE = 2, 3
_SAME = object()

def _scripted(stack: MemoryStack) -> ScriptedTaskAuthorizer:
    assert isinstance(stack.external.authorizer, ScriptedTaskAuthorizer)
    return stack.external.authorizer

async def _space_and_task(stack: MemoryStack, kind: str = "forget") -> tuple[Any, MemoryTask]:
    p, s = await caller_only_principal(), stack.services
    await s.spaces.create(p, space_id=SPACE, retention_days=None, idempotency_key="space-1")
    if kind == "forget":
        a = await s.consolidation.forget(p, space_id=SPACE, reason="cleanup",
                                         idempotency_key="task-1")
    else:
        a = await s.consolidation.export(p, space_id=SPACE, max_items=10, idempotency_key="task-1")
    return p, a.task

async def _binding(stack: MemoryStack, task_id: UUID) -> TaskAuthorizationBinding:
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(CALLER_A) as tx:
        return await tx.task_authorizations.require(CALLER_A, task_id)

def _decision(req: FenceRequirement, **changes: Any) -> FenceDecision:
    c = req.caller
    snapshot = FenceSnapshot(c.tenant_id, c.caller_id, c.client_id, CONTRACT_SCHEMA_VERSION,
                             1, None, NOW, "sha256:" + "0" * 64,
                             (f"client:{c.client_id}",), {})
    return FenceDecision(replace(snapshot, **changes))

class FenceStub:
    def __init__(self, outcome: Any = None, fresh_outcome: Any = _SAME) -> None:
        self.outcome, self.requirements, self.fresh_outcome = outcome, [], fresh_outcome

    def _result(self, req: FenceRequirement, outcome: Any) -> FenceDecision:
        if isinstance(outcome, Exception):
            raise outcome
        return _decision(req) if outcome is None else outcome

    async def get_current(self, requirement: FenceRequirement, *,
                          now: datetime | None = None) -> FenceDecision:
        self.requirements.append(requirement)
        return self._result(requirement, self.outcome)

    async def fresh_second_read(self, requirement: FenceRequirement, previous: FenceDecision, *,
                                now: datetime | None = None) -> FenceDecision:
        self.requirements.append(requirement)
        outcome = self.outcome if self.fresh_outcome is _SAME else self.fresh_outcome
        return self._result(requirement, outcome)

@pytest.mark.parametrize("kind", ["forget", "export"])
async def test_worker_without_authorizer_does_not_call_provider_or_write_artifact(
    stack: MemoryStack, kind: str,
) -> None:
    disabled = build_stack(db(stack), authorizer=None)
    p, task = await _space_and_task(disabled, kind)
    with pytest.raises(TaskAuthorizationUnavailable):
        await disabled.services.consolidation.run_once(CALLER_A, task.task_id, owner="w")
    view = await disabled.services.consolidation.task(p, task.task_id)
    assert view is not None and view["status"] == "queued" and view["attempt"] == 0
    assert disabled.external.calls == []
    assert await count_rows(db(stack), "memory_export_artifacts") == 0
    if kind == "forget":
        p0 = await caller_only_principal()
        await stack.services.consolidation.forget(
            p0, space_id=SPACE, reason="cleanup", idempotency_key="task-1")
        stack.services.consolidation._runner._authorization_contexts.clear()
        with pytest.raises(TaskAuthorizationUnavailable):
            await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="missing")
        assert _scripted(stack).calls == []
        plain = TaskRunner(uow=PostgresMemoryUnitOfWork(db(stack).app_factory),
                           clock=stack.clock, external=NoExternalMemoryProvider())
        assert plain._authorization_contexts == {}
        with pytest.raises(TaskAuthorizationUnavailable):
            await plain.run_once(CALLER_A, task.task_id, owner="plain")
        with pytest.raises(TaskAuthorizationUnavailable):
            await disabled.services.consolidation.run_pending(CALLER_A, SPACE, owner="r")
        assert disabled.external.calls == []

async def test_worker_rejects_mismatched_binding_owner_before_claim_or_side_effect(
    stack: MemoryStack,
) -> None:
    p, task = await _space_and_task(stack)
    runner = stack.services.consolidation._runner
    runner._authorization_contexts[task.task_id] = replace(
        runner._authorization_contexts[task.task_id], owner_digest="sha256:" + "1" * 64)
    before = len(_scripted(stack).calls)
    with pytest.raises(TaskAuthorizationDenied):
        await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="w")
    view = await stack.services.consolidation.task(p, task.task_id)
    assert view is not None and view["status"] == "queued" and view["attempt"] == 0
    assert "lease" not in view and len(_scripted(stack).calls) == before
    assert task.task_id not in runner._authorization_contexts
    assert stack.external.calls == []
    assert await count_rows(db(stack), "memory_export_artifacts") == 0

async def test_revoked_actor_fails_task_without_provider_call_or_artifact(
    stack: MemoryStack,
) -> None:
    _scripted(stack).outcomes.append(TaskAuthorizationDenied())
    p, task = await _space_and_task(stack)
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED
    assert done.error_code == TaskAuthorizationDenied.code and done.result_ref is None
    assert stack.external.calls == []
    assert await count_rows(db(stack), "memory_export_artifacts") == 0
    assert await stack.services.consolidation.task(p, task.task_id) is not None

@pytest.mark.parametrize("failure", [TaskAuthorizationUnavailable(), RuntimeError("secret")])
async def test_authorization_unavailable_leaves_retryable_running_lease_and_no_side_effect(
    stack: MemoryStack, failure: Exception,
) -> None:
    _scripted(stack).outcomes.extend([None, failure])
    p, task = await _space_and_task(stack)
    with pytest.raises(TaskAuthorizationUnavailable) as raised:
        await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="w")
    assert "secret" not in str(raised.value)
    running = await stack.services.consolidation.task(p, task.task_id)
    assert running is not None and running["status"] == "running"
    lease = cast(dict[str, Any], running["lease"])
    assert lease["lease_owner"] == "w" and running["attempt"] == 1
    runner = stack.services.consolidation._runner
    assert task.task_id in runner._authorization_contexts
    assert stack.external.calls == []
    assert await count_rows(db(stack), "memory_export_artifacts") == 0
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(CALLER_A) as tx:
        claimed = await tx.tasks.get(CALLER_A, task.task_id)
    assert claimed is not None
    with pytest.raises(TaskAuthorizationUnavailable):
        await stack.services.consolidation._runner._finish(
            CALLER_A, claimed, "w", _Outcome(TaskStatus.SUCCEEDED,
                                              ExternalCleanup.NOT_REQUIRED, result_ref="x"))
    assert await stack.services.consolidation.run_once(
        CALLER_A, task.task_id, owner="w2") is None
    stack.clock.advance(timedelta(seconds=61))
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="w2")
    assert done is not None and done.status is TaskStatus.SUCCEEDED and done.attempt == TWO
    assert len(stack.external.calls) == 1
    assert task.task_id not in runner._authorization_contexts

@pytest.mark.parametrize("deny_at", [2, 3])
async def test_forget_rechecks_immediately_before_provider_call_and_before_success_commit(
    stack: MemoryStack, deny_at: int,
) -> None:
    _scripted(stack).outcomes.extend([None] * (deny_at - 1) + [TaskAuthorizationDenied()])
    p, task = await _space_and_task(stack)
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == TaskAuthorizationDenied.code
    assert len(_scripted(stack).calls) == deny_at
    assert len(stack.external.calls) == (0 if deny_at == TWO else 1)
    assert await count_rows(db(stack), "memory_export_artifacts") == 0
    assert await stack.services.consolidation.task(p, task.task_id) is not None

async def test_export_revoked_between_database_read_and_artifact_insert_writes_no_artifact(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _scripted(stack).outcomes.extend([None, None, TaskAuthorizationDenied()])
    p, task = await _space_and_task(stack, "export")
    await seed_items(db(stack), CALLER_A, [ItemSeed(SPACE, "export-body", 1)])
    trace = _scripted(stack).trace
    read = PostgresItemRepository.list_unforgotten_for_update
    insert = PostgresExportRepository.insert

    def observed(label: str, method: Any):
        async def call(self: Any, *args: Any, **kwargs: Any) -> Any:
            trace.append(label)
            return await method(self, *args, **kwargs)
        return call

    monkeypatch.setattr(PostgresItemRepository, "list_unforgotten_for_update",
                        observed("db_read", read))
    monkeypatch.setattr(PostgresExportRepository, "insert", observed("artifact_insert", insert))
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == TaskAuthorizationDenied.code and len(_scripted(stack).calls) == THREE
    assert trace == ["authorize", "authorize", "db_read", "authorize"]
    assert "artifact_insert" not in trace
    assert await count_rows(db(stack), "memory_export_artifacts") == 0
    assert await stack.services.consolidation.task(p, task.task_id) is not None
    assert task.task_id not in stack.services.consolidation._runner._authorization_contexts

async def test_owner_rotation_that_preserves_stable_owner_is_allowed_but_revocation_is_denied(
    stack: MemoryStack,
) -> None:
    p = await actor_principal(make_identity())
    assert p.effective_scopes == ("memory:caller",) and p.scopes != frozenset(p.effective_scopes)
    await stack.services.spaces.create(p, space_id=SPACE, retention_days=None, idempotency_key="s")
    task = (await stack.services.consolidation.export(
        p, space_id=SPACE, max_items=10, idempotency_key="t")).task
    binding_before = await _binding(stack, task.task_id)
    _scripted(stack).outcomes.extend([None, TaskAuthorizationUnavailable()])
    with pytest.raises(TaskAuthorizationUnavailable):
        await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-a")
    running = await stack.services.consolidation.task(p, task.task_id)
    assert running is not None and running["status"] == "running"
    assert cast(dict[str, Any], running["lease"])["lease_owner"] == "worker-a"
    runner = stack.services.consolidation._runner
    assert task.task_id in runner._authorization_contexts
    assert await _binding(stack, task.task_id) == binding_before
    _scripted(stack).calls.clear()
    stack.clock.advance(timedelta(seconds=61))
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="worker-b")
    assert done is not None and done.status is TaskStatus.SUCCEEDED and done.attempt == TWO
    assert len(_scripted(stack).calls) == THREE
    assert all(task_obj.lease_owner == "worker-b" and task_obj.lease_epoch == TWO
               for task_obj, _ in _scripted(stack).calls)
    binding_after = await _binding(stack, task.task_id)
    assert binding_after == binding_before
    view = await stack.services.consolidation.task(p, task.task_id)
    assert view is not None and view["task_owner_identity_digest"] == task.owner_digest
    assert task.task_id not in runner._authorization_contexts
    context = TaskAuthorizationContext.from_principal(p)
    await KernelTaskAuthorizer(FenceStub()).authorize(
        task=done, binding=binding_after, context=context, now=stack.clock.now())
    revoked = KernelTaskAuthorizer(FenceStub(None, FenceRejected()))
    with pytest.raises(TaskAuthorizationDenied):
        await revoked.authorize(task=done, binding=binding_after, context=context,
                                now=stack.clock.now())

@pytest.mark.parametrize(
    "case", ["unavailable", "error", "object", "tenant", "digest", "shape", "rollback"]
)
async def test_kernel_task_authorizer_fails_closed_on_fence_and_decision_errors(
    stack: MemoryStack, case: str,
) -> None:
    p, task = await _space_and_task(stack, "export")
    binding = await _binding(stack, task.task_id)
    context = TaskAuthorizationContext.from_principal(p)
    fence = FenceStub()
    req = FenceRequirement(context.caller, context.actor_context,
                           context.effective_scopes, "t", NOW)
    if case == "unavailable":
        fence.outcome = FenceUnavailable()
    elif case == "error":
        fence.outcome = RuntimeError("secret")
    elif case == "object":
        fence.outcome = object()
    elif case == "tenant":
        fence.outcome = _decision(req, tenant_id="other")
    elif case == "digest":
        fence.fresh_outcome = _decision(req, snapshot_digest="sha256:bad")
    elif case == "shape":
        fence.outcome = FenceDecision(cast(Any, object()))
    else:
        fence.outcome = _decision(req, fence_epoch=TWO)
        fence.fresh_outcome = _decision(req, fence_epoch=1)
    with pytest.raises(TaskAuthorizationUnavailable) as raised:
        await KernelTaskAuthorizer(fence).authorize(task=task, binding=binding,
                                                    context=context, now=NOW)
    if case == "error":
        assert "secret" not in str(raised.value)

async def test_kernel_task_authorizer_rejects_missing_or_malformed_context(
    stack: MemoryStack,
) -> None:
    p, task = await _space_and_task(stack, "export")
    binding = await _binding(stack, task.task_id)
    context = TaskAuthorizationContext.from_principal(p)
    authorizer = KernelTaskAuthorizer(FenceStub())
    with pytest.raises(TaskAuthorizationUnavailable):
        await authorizer.authorize(task=task, binding=binding, context=None, now=NOW)
    with pytest.raises(TaskAuthorizationUnavailable):
        await _scripted(stack).authorize(task=task, binding=binding, context=None, now=NOW)
    assert _scripted(stack).calls == []
    broken = (
        replace(context, owner_identity=None), replace(context, effective_scopes=()),
        replace(context, caller=replace(context.caller, not_after=NOW)),
        replace(context, actor_context=replace(context.actor_context, actor_context_not_after=NOW)),
    )
    for value in broken:
        with pytest.raises(TaskAuthorizationDenied):
            await authorizer.authorize(task=task, binding=binding, context=value, now=NOW)
    with pytest.raises(TaskAuthorizationDenied):
        validate_task_binding(task=replace(task, task_id=UUID(int=2)), binding=binding,
                              context=context, now=NOW)

@pytest.mark.parametrize("deny_at", [2, 3])
async def test_reconciliation_worker_also_rechecks_authorization_before_cleanup(
    stack: MemoryStack, deny_at: int,
) -> None:
    stack.external.outcomes.append(ExternalCleanup.UNCONFIRMED)
    p, task = await _space_and_task(stack)
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.external_cleanup is ExternalCleanup.UNCONFIRMED
    stack.external.calls.clear()
    _scripted(stack).calls.clear()
    before = await read_events(db(stack))
    _scripted(stack).outcomes.extend([None] * (deny_at - 1) + [TaskAuthorizationDenied()])
    with pytest.raises(TaskAuthorizationDenied):
        await stack.services.consolidation.run_pending(CALLER_A, SPACE, owner="reconciler")
    assert len(_scripted(stack).calls) == deny_at
    assert len(stack.external.calls) == (0 if deny_at == TWO else 1)
    live = await query_scalar(db(stack), "SELECT count(*) FROM "
        "memory.memory_task_reconciliation_leases "
        "WHERE task_id=:task_id AND lease_owner=:owner AND finished_at IS NULL",
        task_id=task.task_id, owner="reconciler")
    assert live == 1
    view = await stack.services.consolidation.task(p, task.task_id)
    assert view is not None
    ext = cast(dict[str, Any], cast(dict[str, Any], view["extensions"])["com.omniagent.ars/memory"])
    assert ext["external_cleanup"] == "unconfirmed" and await read_events(db(stack)) == before
# fmt: on
