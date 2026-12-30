from __future__ import annotations

# fmt: off
import asyncio
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, cast
from uuid import UUID, uuid4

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
from sqlalchemy import text

from ars.domains.memory.application.task_authorization import (
    KernelTaskAuthorizer,
    TaskAuthorizationContext,
    validate_task_binding,
)
from ars.domains.memory.application.task_execution import TaskRunner, _Outcome
from ars.domains.memory.domain import ExternalCleanup, TaskStatus
from ars.domains.memory.domain.errors import TaskAuthorizationDenied, TaskAuthorizationUnavailable
from ars.domains.memory.domain.task_authorization import (
    TaskAuthorizationBinding,
    TaskAuthorizationBindingMissing,
)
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
ART, DEN = "memory_export_artifacts", TaskAuthorizationDenied.code
EXT, LEASES = "com.omniagent.ars/memory", "memory.memory_task_reconciliation_leases"
def _scripted(stack: MemoryStack) -> ScriptedTaskAuthorizer:
    assert isinstance(stack.external.authorizer, ScriptedTaskAuthorizer)
    return stack.external.authorizer
def _ext(view: dict[str, object]) -> dict[str, Any]:
    return cast(dict[str, Any], cast(dict[str, Any], view["extensions"])[EXT])
async def _space_and_task(stack: MemoryStack, kind: str = "forget") -> tuple[Any, MemoryTask]:
    p, s = await caller_only_principal(), stack.services
    await s.spaces.create(p, space_id=SPACE, retention_days=None, idempotency_key="space-1")
    a = await (s.consolidation.forget(p, space_id=SPACE, reason="cleanup", idempotency_key="task-1")
               if kind == "forget" else s.consolidation.export(
                   p, space_id=SPACE, max_items=10, idempotency_key="task-1"))
    return p, a.task
async def _binding(stack: MemoryStack, task_id: UUID) -> TaskAuthorizationBinding:
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(CALLER_A) as tx:
        return await tx.task_authorizations.require(CALLER_A, task_id)
def _decision(req: FenceRequirement, **changes: Any) -> FenceDecision:
    c = req.caller
    snapshot = FenceSnapshot(c.tenant_id, c.caller_id, c.client_id, CONTRACT_SCHEMA_VERSION, 1,
                             None, NOW, "sha256:" + "0" * 64, (f"client:{c.client_id}",), {})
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
    stack: MemoryStack, kind: str) -> None:
    disabled = build_stack(db(stack), authorizer=None)
    p, task = await _space_and_task(disabled, kind)
    s = disabled.services.consolidation
    with pytest.raises(TaskAuthorizationUnavailable):
        await s.run_once(CALLER_A, task.task_id, owner="w")
    view = await s.task(p, task.task_id)
    assert view is not None and view["status"] == "queued" and view["attempt"] == 0
    assert await count_rows(db(stack), ART) == 0
    if kind == "forget":
        base = stack.services.consolidation
        await base.forget(p, space_id=SPACE, reason="cleanup", idempotency_key="task-1")
        base._runner._authorization_contexts.clear()
        with pytest.raises(TaskAuthorizationUnavailable):
            await base.run_once(CALLER_A, task.task_id, owner="missing")
        assert _scripted(stack).calls == []
        plain = TaskRunner(uow=PostgresMemoryUnitOfWork(db(stack).app_factory),
                           clock=stack.clock, external=NoExternalMemoryProvider())
        with pytest.raises(TaskAuthorizationUnavailable):
            await plain.run_once(CALLER_A, task.task_id, owner="plain")
        with pytest.raises(TaskAuthorizationUnavailable):
            await s.run_pending(CALLER_A, SPACE, owner="r")
        assert disabled.external.calls == []
async def test_worker_rejects_mismatched_binding_owner_before_claim_or_side_effect(
    stack: MemoryStack) -> None:
    p, task = await _space_and_task(stack)
    s, runner = stack.services.consolidation, stack.services.consolidation._runner
    runner._authorization_contexts[task.task_id] = replace(
        runner._authorization_contexts[task.task_id], owner_digest="sha256:" + "1" * 64)
    with pytest.raises(TaskAuthorizationDenied):
        await s.run_once(CALLER_A, task.task_id, owner="w")
    view = await s.task(p, task.task_id)
    assert view is not None and view["status"] == "queued" and view["attempt"] == 0
    assert "lease" not in view and _scripted(stack).calls == []
    assert task.task_id not in runner._authorization_contexts and stack.external.calls == []
    assert await count_rows(db(stack), ART) == 0
async def test_revoked_actor_fails_task_without_provider_call_or_artifact(
    stack: MemoryStack) -> None:
    _scripted(stack).outcomes.append(TaskAuthorizationDenied())
    p, task = await _space_and_task(stack)
    s = stack.services.consolidation
    done = await s.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == DEN
    assert stack.external.calls == [] and await count_rows(db(stack), ART) == 0
    assert await s.task(p, task.task_id) is not None
@pytest.mark.parametrize("failure", [TaskAuthorizationUnavailable(), RuntimeError("secret")])
async def test_authorization_unavailable_leaves_retryable_running_lease_and_no_side_effect(
    stack: MemoryStack, failure: Exception) -> None:
    _scripted(stack).outcomes.extend([None, failure])
    p, task = await _space_and_task(stack)
    s, runner = stack.services.consolidation, stack.services.consolidation._runner
    with pytest.raises(TaskAuthorizationUnavailable) as raised:
        await s.run_once(CALLER_A, task.task_id, owner="w")
    assert "secret" not in str(raised.value)
    running = await s.task(p, task.task_id)
    assert running is not None and running["status"] == "running" and running["attempt"] == 1
    assert cast(dict[str, Any], running["lease"])["lease_owner"] == "w"
    assert task.task_id in runner._authorization_contexts and stack.external.calls == []
    assert await count_rows(db(stack), ART) == 0
    with pytest.raises(TaskAuthorizationUnavailable):
        await runner._finish(CALLER_A, task, "w", _Outcome(
            TaskStatus.SUCCEEDED, ExternalCleanup.NOT_REQUIRED, "x"))
    assert await s.run_once(CALLER_A, task.task_id, owner="w2") is None
    stack.clock.advance(timedelta(seconds=61))
    done = await s.run_once(CALLER_A, task.task_id, owner="w2")
    assert done is not None and done.status is TaskStatus.SUCCEEDED and done.attempt == TWO
    assert len(stack.external.calls) == 1 and task.task_id not in runner._authorization_contexts
@pytest.mark.parametrize("deny_at", [2, 3])
async def test_forget_rechecks_immediately_before_provider_call_and_before_success_commit(
    stack: MemoryStack, deny_at: int) -> None:
    _scripted(stack).outcomes.extend([None] * (deny_at - 1) + [TaskAuthorizationDenied()])
    p, task = await _space_and_task(stack)
    s = stack.services.consolidation
    done = await s.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == DEN and len(_scripted(stack).calls) == deny_at
    assert len(stack.external.calls) == (0 if deny_at == TWO else 1)
    assert await count_rows(db(stack), ART) == 0
    assert await s.task(p, task.task_id) is not None
async def test_export_revoked_between_database_read_and_artifact_insert_writes_no_artifact(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch) -> None:
    _scripted(stack).outcomes.extend([None, None, TaskAuthorizationDenied()])
    p, task = await _space_and_task(stack, "export")
    await seed_items(db(stack), CALLER_A, [ItemSeed(SPACE, "export-body", 1)])
    trace, read = _scripted(stack).trace, PostgresItemRepository.list_unforgotten_for_update
    insert = PostgresExportRepository.insert
    def observed(label: str, method: Any):
        async def call(self: Any, *args: Any, **kwargs: Any) -> Any:
            trace.append(label)
            return await method(self, *args, **kwargs)
        return call
    monkeypatch.setattr(PostgresItemRepository, "list_unforgotten_for_update",
                        observed("db_read", read))
    monkeypatch.setattr(PostgresExportRepository, "insert", observed("artifact_insert", insert))
    s = stack.services.consolidation
    done = await s.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == DEN and len(_scripted(stack).calls) == THREE
    assert trace == ["authorize", "authorize", "db_read", "authorize"]
    assert "artifact_insert" not in trace and await count_rows(db(stack), ART) == 0
    assert await s.task(p, task.task_id) is not None
    assert task.task_id not in s._runner._authorization_contexts
@pytest.mark.parametrize("mode,expected", [("denied", TaskAuthorizationDenied),
    ("unavailable", TaskAuthorizationUnavailable), ("missing", TaskAuthorizationBindingMissing)])
async def test_reconciliation_batch_isolates_first_task_failures(
    stack: MemoryStack, mode: str, expected: type[Exception]) -> None:
    stack.external.outcomes.append(ExternalCleanup.CONFIRMED)
    p, first = await _space_and_task(stack)
    at = NOW + timedelta(seconds=1)
    second = replace(first, task_id=uuid4(), created_at=at, updated_at=at)
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(CALLER_A) as tx:
        await tx.tasks.insert(second)
        await tx.task_authorizations.insert(TaskAuthorizationBinding.issue(
            subject=p, space_id=SPACE, task_id=second.task_id, created_at=at))
    if mode == "missing":
        async with db(stack).admin_engine.begin() as connection:
            await connection.execute(text("SET LOCAL session_replication_role = replica"))
            await connection.execute(text("DELETE FROM memory.memory_task_authorization_bindings "
                                          "WHERE task_id=:task_id"), {"task_id": first.task_id})
    else:
        _scripted(stack).outcomes.append(expected())
    s = stack.services.consolidation
    with pytest.raises(expected):
        await s.run_pending(CALLER_A, SPACE, owner="reconciler")
    assert len(stack.external.calls) == 1
    first_view, second_view = [await s.task(p, tid) for tid in (first.task_id, second.task_id)]
    assert first_view is not None and second_view is not None
    assert _ext(first_view)["external_cleanup"] == "pending_reconciliation"
    assert (_ext(second_view)["external_cleanup"], second_view["status"]) == (
        "confirmed", "succeeded")
@pytest.mark.parametrize("mode", ["run_once", "reconcile"])
async def test_final_authorization_runs_before_space_lock(stack: MemoryStack, mode: str) -> None:
    if mode == "reconcile":
        stack.external.outcomes.extend([ExternalCleanup.UNCONFIRMED, ExternalCleanup.CONFIRMED])
    _, task = await _space_and_task(stack)
    s = stack.services.consolidation
    if mode == "reconcile":
        await s.run_once(CALLER_A, task.task_id, owner="setup")
        _scripted(stack).calls.clear()
    entered, release = asyncio.Event(), asyncio.Event()
    async def hook(_task: MemoryTask, count: int) -> None:
        if count == THREE:
            entered.set()
            await release.wait()
    _scripted(stack).hook = hook
    work = asyncio.create_task(s.run_once(CALLER_A, task.task_id, owner="w")
                               if mode == "run_once" else s.run_pending(CALLER_A, SPACE, owner="r"))
    await asyncio.wait_for(entered.wait(), timeout=1)
    async with db(stack).admin_engine.begin() as connection:
        locked = await connection.scalar(text("SELECT 1 FROM memory.memory_spaces "
            "WHERE space_id=:space_id FOR UPDATE NOWAIT"), {"space_id": SPACE})
    release.set()
    done = await work
    assert locked == 1 and (done == 1 if mode == "reconcile"
                            else cast(Any, done).status is TaskStatus.SUCCEEDED)
async def test_owner_rotation_that_preserves_stable_owner_is_allowed_but_revocation_is_denied(
    stack: MemoryStack) -> None:
    p = await actor_principal(make_identity())
    assert p.effective_scopes == ("memory:caller",) and p.scopes != frozenset(p.effective_scopes)
    await stack.services.spaces.create(p, space_id=SPACE, retention_days=None, idempotency_key="s")
    s = stack.services.consolidation
    task = (await s.export(p, space_id=SPACE, max_items=10, idempotency_key="t")).task
    binding_before = await _binding(stack, task.task_id)
    _scripted(stack).outcomes.extend([None, TaskAuthorizationUnavailable()])
    with pytest.raises(TaskAuthorizationUnavailable):
        await s.run_once(CALLER_A, task.task_id, owner="worker-a")
    running = await s.task(p, task.task_id)
    assert running is not None and running["status"] == "running"
    assert cast(dict[str, Any], running["lease"])["lease_owner"] == "worker-a"
    runner = s._runner
    contexts = runner._authorization_contexts
    assert task.task_id in contexts
    assert await _binding(stack, task.task_id) == binding_before
    _scripted(stack).calls.clear()
    stack.clock.advance(timedelta(seconds=61))
    done = await s.run_once(CALLER_A, task.task_id, owner="worker-b")
    assert done is not None and done.status is TaskStatus.SUCCEEDED and done.attempt == TWO
    assert len(_scripted(stack).calls) == THREE
    assert all(task_obj.lease_owner == "worker-b" and task_obj.lease_epoch == TWO
               for task_obj, _ in _scripted(stack).calls)
    assert await _binding(stack, task.task_id) == binding_before
    assert done.owner_digest == task.owner_digest and task.task_id not in contexts
    context = TaskAuthorizationContext.from_principal(p)
    revoked = KernelTaskAuthorizer(FenceStub(None, FenceRejected()))
    with pytest.raises(TaskAuthorizationDenied):
        await revoked.authorize(task=done, binding=binding_before, context=context,
                                now=stack.clock.now())
@pytest.mark.parametrize("case", ["unavailable", "error", "object", "tenant", "digest", "shape",
                                  "rollback"])
async def test_kernel_task_authorizer_fails_closed_on_fence_and_decision_errors(
    stack: MemoryStack, case: str) -> None:
    p, task = await _space_and_task(stack, "export")
    binding = await _binding(stack, task.task_id)
    context = TaskAuthorizationContext.from_principal(p)
    fence = FenceStub()
    c = context
    req = FenceRequirement(c.caller, c.actor_context, c.effective_scopes, "t", NOW)
    if case == "digest":
        fence.fresh_outcome = _decision(req, snapshot_digest="sha256:bad")
    elif case == "rollback":
        fence.outcome = _decision(req, fence_epoch=TWO)
        fence.fresh_outcome = _decision(req, fence_epoch=1)
    else:
        fence.outcome = {"unavailable": FenceUnavailable(), "error": RuntimeError("secret"),
                         "object": object(), "tenant": _decision(req, tenant_id="other"),
                         "shape": FenceDecision(cast(Any, object()))}[case]
    with pytest.raises(TaskAuthorizationUnavailable) as raised:
        await KernelTaskAuthorizer(fence).authorize(
            task=task, binding=binding, context=context, now=NOW)
    if case == "error":
        assert "secret" not in str(raised.value)
async def test_kernel_task_authorizer_rejects_missing_or_malformed_context(
    stack: MemoryStack) -> None:
    p, task = await _space_and_task(stack, "export")
    binding, authorizer = await _binding(stack, task.task_id), KernelTaskAuthorizer(FenceStub())
    context = TaskAuthorizationContext.from_principal(p)
    with pytest.raises(TaskAuthorizationUnavailable):
        await authorizer.authorize(task=task, binding=binding, context=None, now=NOW)
    with pytest.raises(TaskAuthorizationUnavailable):
        await _scripted(stack).authorize(task=task, binding=binding, context=None, now=NOW)
    assert _scripted(stack).calls == []
    broken = (replace(context, owner_identity=None), replace(context, effective_scopes=()),
              replace(context, caller=replace(context.caller, not_after=NOW)),
              replace(context, actor_context=replace(
                  context.actor_context, actor_context_not_after=NOW)))
    for value in broken:
        with pytest.raises(TaskAuthorizationDenied):
            await authorizer.authorize(task=task, binding=binding, context=value, now=NOW)
    with pytest.raises(TaskAuthorizationDenied):
        validate_task_binding(task=replace(task, task_id=UUID(int=2)), binding=binding,
                              context=context, now=NOW)
@pytest.mark.parametrize("deny_at", [2, 3])
async def test_reconciliation_worker_also_rechecks_authorization_before_cleanup(
    stack: MemoryStack, deny_at: int) -> None:
    stack.external.outcomes.append(ExternalCleanup.UNCONFIRMED)
    p, task = await _space_and_task(stack)
    s = stack.services.consolidation
    done = await s.run_once(CALLER_A, task.task_id, owner="w")
    assert done is not None and done.external_cleanup is ExternalCleanup.UNCONFIRMED
    stack.external.calls.clear()
    _scripted(stack).calls.clear()
    before = await read_events(db(stack))
    _scripted(stack).outcomes.extend([None] * (deny_at - 1) + [TaskAuthorizationDenied()])
    with pytest.raises(TaskAuthorizationDenied):
        await s.run_pending(CALLER_A, SPACE, owner="reconciler")
    assert len(_scripted(stack).calls) == deny_at
    assert len(stack.external.calls) == (0 if deny_at == TWO else 1)
    live = await query_scalar(db(stack), f"SELECT count(*) FROM {LEASES} "
        "WHERE task_id=:task_id AND lease_owner=:owner AND finished_at IS NULL",
        task_id=task.task_id, owner="reconciler")
    view = await s.task(p, task.task_id)
    assert live == 1 and view is not None
    assert (_ext(view)["external_cleanup"], await read_events(db(stack))) == (
        "unconfirmed", before)
# fmt: on
