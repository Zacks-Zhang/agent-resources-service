from __future__ import annotations

# fmt: off
import asyncio
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
from memory.manual import support as sp
from sqlalchemy import text

from ars.contracts import identity as ids
from ars.domains.memory.application import task_authorization as auth
from ars.domains.memory.application.task_execution import TaskRunner, _Outcome
from ars.domains.memory.domain import ExternalCleanup, TaskStatus
from ars.domains.memory.domain import task_authorization as binding_model
from ars.domains.memory.domain.errors import TaskAuthorizationDenied, TaskAuthorizationUnavailable
from ars.domains.memory.domain.tasks import MemoryTask
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork
from ars.domains.memory.infrastructure.exports import PostgresExportRepository
from ars.domains.memory.infrastructure.items import PostgresItemRepository
from ars.domains.memory.providers.external import NoExternalMemoryProvider
from ars.kernel.identity import DelegationEntry
from ars.kernel.identity import fence as kf

pytestmark, pytest_plugins = pytest.mark.asyncio, ["memory.manual.support"]
SPACE, TWO, THREE, _SAME = "space-auth-enforcement", 2, 3, object()
ART, DEN = "memory_export_artifacts", TaskAuthorizationDenied.code
EXT, LEASES = "com.omniagent.ars/memory", "memory.memory_task_reconciliation_leases"
A, NOW, db, count = sp.CALLER_A, sp.NOW, sp.db, sp.count_rows
Denied, Unavailable = TaskAuthorizationDenied, TaskAuthorizationUnavailable
Kernel, Context = auth.KernelTaskAuthorizer, auth.TaskAuthorizationContext

async def _raises(exc: type[Exception], op: Any) -> Exception:
    with pytest.raises(exc) as caught:
        await op
    return caught.value
def _scripted(stack: sp.MemoryStack) -> sp.ScriptedTaskAuthorizer:
    assert isinstance(stack.external.authorizer, sp.ScriptedTaskAuthorizer)
    return stack.external.authorizer
def _ext(view: dict[str, object]) -> dict[str, Any]:
    return cast(dict[str, Any], cast(dict[str, Any], view["extensions"])[EXT])
async def _task(stack: sp.MemoryStack, kind: str = "forget", *,
                actor: bool = False) -> tuple[Any, Any, MemoryTask]:
    p = await (sp.actor_principal(sp.make_identity()) if actor else sp.caller_only_principal())
    s = stack.services.consolidation
    await stack.services.spaces.create(p, space_id=SPACE, retention_days=None, idempotency_key="s")
    a = await (s.forget(p, space_id=SPACE, reason="cleanup", idempotency_key="t")
               if kind == "forget" else s.export(p, space_id=SPACE, max_items=10,
                                                  idempotency_key="t"))
    return p, s, a.task
async def _binding(stack: sp.MemoryStack, task_id: UUID) -> binding_model.TaskAuthorizationBinding:
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(A) as tx:
        return await tx.task_authorizations.require(A, task_id)
def _decision(req: kf.FenceRequirement, **changes: Any) -> kf.FenceDecision:
    c = req.caller
    snapshot = kf.FenceSnapshot(c.tenant_id, c.caller_id, c.client_id, kf.CONTRACT_SCHEMA_VERSION,
        1, None, NOW, "sha256:" + "0" * 64, (f"client:{c.client_id}",), {})
    return kf.FenceDecision(replace(snapshot, **changes))
class FenceStub:
    def __init__(self, outcome: Any = None, fresh_outcome: Any = _SAME) -> None:
        self.outcome, self.reads, self.fresh_outcome = outcome, [], fresh_outcome
    def _result(self, req: kf.FenceRequirement, outcome: Any) -> kf.FenceDecision:
        if isinstance(outcome, Exception):
            raise outcome
        return _decision(req) if outcome is None else outcome
    async def get_current(self, requirement: kf.FenceRequirement, *,
                          now: datetime | None = None) -> kf.FenceDecision:
        self.reads.append(("get_current", requirement))
        return self._result(requirement, self.outcome)
    async def fresh_second_read(self, requirement: kf.FenceRequirement,
                                previous: kf.FenceDecision, *,
                                now: datetime | None = None) -> kf.FenceDecision:
        self.reads.append(("fresh_second_read", requirement))
        return self._result(requirement, self.outcome if self.fresh_outcome is _SAME
                            else self.fresh_outcome)
@pytest.mark.parametrize("kind", ["forget", "export"])
async def test_worker_without_authorizer_does_not_call_provider_or_write_artifact(
    stack: sp.MemoryStack, kind: str) -> None:
    disabled = sp.build_stack(db(stack), authorizer=None)
    p, s, task = await _task(disabled, kind)
    await _raises(Unavailable, s.run_once(A, task.task_id, owner="w"))
    view = await s.task(p, task.task_id)
    assert view is not None and (view["status"], view["attempt"], await count(db(stack), ART)) == (
        "queued", 0, 0)
    if kind == "forget":
        base = stack.services.consolidation
        await base.forget(p, space_id=SPACE, reason="cleanup", idempotency_key="task-1")
        base._runner._authorization_contexts.clear()
        await _raises(Unavailable, base.run_once(A, task.task_id, owner="missing"))
        assert _scripted(stack).calls == []
        plain = TaskRunner(uow=PostgresMemoryUnitOfWork(db(stack).app_factory),
                           clock=stack.clock, external=NoExternalMemoryProvider())
        await _raises(Unavailable, plain.run_once(A, task.task_id, owner="plain"))
        await _raises(Unavailable, s.run_pending(A, SPACE, owner="r"))
        assert disabled.external.calls == []
async def test_worker_rejects_mismatched_binding_owner_before_claim_or_side_effect(
    stack: sp.MemoryStack) -> None:
    p, _, task = await _task(stack)
    s, runner = stack.services.consolidation, stack.services.consolidation._runner
    runner._authorization_contexts[task.task_id] = replace(
        runner._authorization_contexts[task.task_id], owner_digest="sha256:" + "1" * 64)
    await _raises(Denied, s.run_once(A, task.task_id, owner="w"))
    view = await s.task(p, task.task_id)
    assert view is not None and (view["status"], view["attempt"]) == ("queued", 0)
    assert "lease" not in view and _scripted(stack).calls == []
    assert task.task_id not in runner._authorization_contexts and stack.external.calls == []
    assert await count(db(stack), ART) == 0
async def test_revoked_actor_fails_task_without_provider_call_or_artifact(
    stack: sp.MemoryStack) -> None:
    _scripted(stack).outcomes.append(Denied())
    p, s, task = await _task(stack)
    done = await s.run_once(A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == DEN
    assert stack.external.calls == [] and await count(db(stack), ART) == 0
    assert await s.task(p, task.task_id) is not None
@pytest.mark.parametrize("failure", [Unavailable(), RuntimeError("secret")])
async def test_authorization_unavailable_leaves_retryable_running_lease_and_no_side_effect(
    stack: sp.MemoryStack, failure: Exception) -> None:
    _scripted(stack).outcomes.extend([None, failure])
    p, _, task = await _task(stack)
    s, runner = stack.services.consolidation, stack.services.consolidation._runner
    raised = await _raises(Unavailable, s.run_once(A, task.task_id, owner="w"))
    assert "secret" not in str(raised)
    running = await s.task(p, task.task_id)
    assert running is not None and running["status"] == "running" and running["attempt"] == 1
    assert cast(dict[str, Any], running["lease"])["lease_owner"] == "w"
    assert task.task_id in runner._authorization_contexts and stack.external.calls == []
    assert await count(db(stack), ART) == 0
    await _raises(Unavailable, runner._finish(A, task, "w",
        _Outcome(TaskStatus.SUCCEEDED, ExternalCleanup.NOT_REQUIRED, "x")))
    assert await s.run_once(A, task.task_id, owner="w2") is None
    stack.clock.advance(timedelta(seconds=61))
    done = await s.run_once(A, task.task_id, owner="w2")
    assert done is not None and done.status is TaskStatus.SUCCEEDED and done.attempt == TWO
    assert len(stack.external.calls) == 1 and task.task_id not in runner._authorization_contexts
@pytest.mark.parametrize("deny_at", [2, 3])
async def test_forget_rechecks_immediately_before_provider_call_and_before_success_commit(
    stack: sp.MemoryStack, deny_at: int) -> None:
    _scripted(stack).outcomes.extend([None] * (deny_at - 1) + [Denied()])
    p, s, task = await _task(stack)
    done = await s.run_once(A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == DEN and len(_scripted(stack).calls) == deny_at
    assert len(stack.external.calls) == (0 if deny_at == TWO else 1)
    assert await count(db(stack), ART) == 0 and await s.task(p, task.task_id) is not None
async def test_export_revoked_between_database_read_and_artifact_insert_writes_no_artifact(
    stack: sp.MemoryStack, monkeypatch: pytest.MonkeyPatch) -> None:
    _scripted(stack).outcomes.extend([None, None, Denied()])
    p, s, task = await _task(stack, "export")
    await sp.seed_items(db(stack), A, [sp.ItemSeed(SPACE, "export-body", 1)])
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
    done = await s.run_once(A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.result_ref is None
    assert done.error_code == DEN and len(_scripted(stack).calls) == THREE
    assert trace == ["authorize", "authorize", "db_read", "authorize"]
    assert "artifact_insert" not in trace and await count(db(stack), ART) == 0
    assert await s.task(p, task.task_id) is not None
    assert task.task_id not in s._runner._authorization_contexts
@pytest.mark.parametrize("mode,expected", [("denied", Denied), ("unavailable", Unavailable),
    ("missing", binding_model.TaskAuthorizationBindingMissing)])
async def test_reconciliation_batch_isolates_first_task_failures(
    stack: sp.MemoryStack, mode: str, expected: type[Exception]) -> None:
    stack.external.outcomes.append(ExternalCleanup.CONFIRMED)
    p, s, first = await _task(stack)
    at = NOW + timedelta(seconds=1)
    second = replace(first, task_id=uuid4(), created_at=at, updated_at=at)
    async with PostgresMemoryUnitOfWork(db(stack).app_factory)(A) as tx:
        await tx.tasks.insert(second)
        await tx.task_authorizations.insert(binding_model.TaskAuthorizationBinding.issue(
            subject=p, space_id=SPACE, task_id=second.task_id, created_at=at))
    if mode == "missing":
        async with db(stack).admin_engine.begin() as connection:
            await connection.execute(text("SET LOCAL session_replication_role = replica"))
            await connection.execute(text("DELETE FROM memory.memory_task_authorization_bindings "
                                          "WHERE task_id=:task_id"), {"task_id": first.task_id})
    else:
        _scripted(stack).outcomes.append(expected())
    await _raises(expected, s.run_pending(A, SPACE, owner="reconciler"))
    assert len(stack.external.calls) == 1
    first_view, second_view = [await s.task(p, tid) for tid in (first.task_id, second.task_id)]
    assert first_view is not None and second_view is not None
    assert (_ext(first_view)["external_cleanup"], _ext(second_view)["external_cleanup"],
            second_view["status"]) == ("pending_reconciliation", "confirmed", "succeeded")
@pytest.mark.parametrize("mode", ["run_once", "reconcile"])
async def test_final_authorization_runs_before_space_lock(stack: sp.MemoryStack, mode: str) -> None:
    if mode == "reconcile":
        stack.external.outcomes.extend([ExternalCleanup.UNCONFIRMED, ExternalCleanup.CONFIRMED])
    _, s, task = await _task(stack)
    if mode == "reconcile":
        await s.run_once(A, task.task_id, owner="setup")
        _scripted(stack).calls.clear()
    entered, release = asyncio.Event(), asyncio.Event()
    async def hook(_task: MemoryTask, calls: int) -> None:
        if calls == THREE:
            entered.set()
            await release.wait()
    _scripted(stack).hook = hook
    work = asyncio.create_task(s.run_once(A, task.task_id, owner="w")
        if mode == "run_once" else s.run_pending(A, SPACE, owner="r"))
    await asyncio.wait_for(entered.wait(), timeout=1)
    async with db(stack).admin_engine.begin() as connection:
        locked = await connection.scalar(text("SELECT 1 FROM memory.memory_spaces "
            "WHERE space_id=:space_id FOR UPDATE NOWAIT"), {"space_id": SPACE})
    release.set()
    done = await work
    assert locked == 1 and (done == 1 if mode == "reconcile"
                            else cast(Any, done).status is TaskStatus.SUCCEEDED)
async def test_owner_rotation_that_preserves_stable_owner_is_allowed_but_revocation_is_denied(
    stack: sp.MemoryStack) -> None:
    p, s, task = await _task(stack, actor=True)
    at = NOW + timedelta(seconds=30)
    p2 = sp.principal_for(await sp.verified_actor(sp.make_identity(),
        credential=sp.credential_digest("rotated-token"), now=at))
    old, new = p.authenticated_caller, p2.authenticated_caller
    assert p.effective_scopes == p2.effective_scopes and p.owner_digest == p2.owner_digest
    assert p.actor.assertion_key_fingerprint != p2.actor.assertion_key_fingerprint
    assert old.credential_generation_digest != new.credential_generation_digest
    assert new.not_after > old.not_after and p.authz_context_hash != p2.authz_context_hash
    binding = await _binding(stack, task.task_id)
    context, fence = Context.from_principal(p2), FenceStub()
    authorizer = Kernel(fence)
    await authorizer.authorize(task=task, binding=binding, context=context, now=at)
    assert [name for name, _ in fence.reads] == ["get_current", "fresh_second_read"]
    assert all(req.caller == new and req.actor_context == p2.actor
               and req.effective_scopes == p2.effective_scopes for _, req in fence.reads)
    assert await _binding(stack, task.task_id) == binding
    late = replace(p2.actor,
        actor_context_not_after=binding.credential_not_after + timedelta(hours=1))
    late_ctx = replace(context, actor_context=late, authz_context_hash=
        ids.effective_authorization_context_digest(late, new.credential_generation_digest))
    await _raises(Denied, authorizer.authorize(task=task, binding=binding,
        context=late_ctx, now=binding.credential_not_after))
    revoked = Kernel(FenceStub(None, kf.FenceRejected()))
    await _raises(Denied, revoked.authorize(task=task, binding=binding, context=context, now=at))
async def test_rotated_kernel_context_completes_forget_without_rewriting_binding(
    stack: sp.MemoryStack) -> None:
    fence = FenceStub()
    kernel_stack = sp.build_stack(db(stack), authorizer=Kernel(fence))
    p, s, task = await _task(kernel_stack, "forget", actor=True)
    binding = await _binding(kernel_stack, task.task_id)
    rotated = sp.principal_for(await sp.verified_actor(sp.make_identity(),
        credential=sp.credential_digest("rotated-token"), now=NOW + timedelta(seconds=30)))
    s._runner._authorization_contexts[task.task_id] = Context.from_principal(rotated)
    kernel_stack.clock.advance(timedelta(seconds=30))
    done = await s.run_once(A, task.task_id, owner="rotated-worker")
    assert done is not None and done.status is TaskStatus.SUCCEEDED
    assert len(fence.reads) == THREE * TWO and all(req.caller == rotated.authenticated_caller
        and req.effective_scopes == rotated.effective_scopes for _, req in fence.reads)
    assert len(kernel_stack.external.calls) == 1 and await count(db(kernel_stack), ART) == 0
    assert await _binding(kernel_stack, task.task_id) == binding
@pytest.mark.parametrize("change", ["owner", "issuer", "session", "delegation", "scope"])
async def test_kernel_context_identity_mutations_fail_before_provider_or_success(
    stack: sp.MemoryStack, change: str) -> None:
    kernel_stack = sp.build_stack(db(stack), authorizer=Kernel(FenceStub()))
    p, s, task = await _task(kernel_stack, "forget", actor=True)
    context = s._runner._authorization_contexts[task.task_id]
    if change == "owner":
        actor = replace(context.actor_context, actor_subject="other-owner")
        owner = replace(context.owner_identity, actor_subject="other-owner")
        context = replace(context, actor_context=actor, owner_identity=owner,
            owner_digest=ids.task_owner_identity_digest(owner.to_mapping()),
            authz_context_hash=ids.effective_authorization_context_digest(
                actor, context.caller.credential_generation_digest))
    elif change == "scope":
        context = replace(context, effective_scopes=("memory:admin",))
    elif change == "delegation":
        actor = replace(context.actor_context, delegation_chain=(
            DelegationEntry("grant-1", "https://issuer.example", "subject",
                "ars://resource/memory", "sha256:" + "3" * 64, NOW + timedelta(hours=1)),))
        context = replace(context, actor_context=actor, authz_context_hash=
            ids.effective_authorization_context_digest(
                actor, context.caller.credential_generation_digest))
    else:
        actor = (replace(context.actor_context, actor_issuer="https://other.example")
                 if change == "issuer" else replace(context.actor_context,
                     session=replace(context.actor_context.session, epoch="8")))
        authz = ids.effective_authorization_context_digest(
            actor, context.caller.credential_generation_digest)
        context = replace(context, actor_context=actor, authz_context_hash=authz)
    s._runner._authorization_contexts[task.task_id] = context
    await _raises(Denied, s.run_once(A, task.task_id, owner="w"))
    view = await s.task(p, task.task_id)
    assert view is not None and (view["status"], view["attempt"]) == ("queued", 0)
    assert (kernel_stack.external.calls, await count(db(kernel_stack), ART)) == ([], 0)
async def test_kernel_fence_revocation_fails_forget_before_provider(stack: sp.MemoryStack) -> None:
    fence = FenceStub(None, kf.FenceRejected())
    kernel_stack = sp.build_stack(db(stack), authorizer=Kernel(fence))
    _, s, task = await _task(kernel_stack)
    done = await s.run_once(A, task.task_id, owner="w")
    assert done is not None and done.status is TaskStatus.FAILED and done.error_code == DEN
    assert [name for name, _ in fence.reads] == ["get_current", "fresh_second_read"]
    assert (kernel_stack.external.calls, await count(db(kernel_stack), ART)) == ([], 0)
async def test_expired_worker_lease_is_reclaimed_preserving_owner_and_binding(
    stack: sp.MemoryStack) -> None:
    p, s, task = await _task(stack, "export", actor=True)
    binding = await _binding(stack, task.task_id)
    _scripted(stack).outcomes.extend([None, Unavailable()])
    await _raises(Unavailable, s.run_once(A, task.task_id, owner="worker-a"))
    running = await s.task(p, task.task_id)
    assert running is not None and running["status"] == "running"
    assert cast(dict[str, Any], running["lease"])["lease_owner"] == "worker-a"
    contexts = s._runner._authorization_contexts
    assert task.task_id in contexts and await _binding(stack, task.task_id) == binding
    _scripted(stack).calls.clear()
    stack.clock.advance(timedelta(seconds=61))
    done = await s.run_once(A, task.task_id, owner="worker-b")
    assert done is not None and done.status is TaskStatus.SUCCEEDED and done.attempt == TWO
    assert len(_scripted(stack).calls) == THREE
    assert all(t.lease_owner == "worker-b" and t.lease_epoch == TWO
               for t, _ in _scripted(stack).calls)
    assert await _binding(stack, task.task_id) == binding
    assert done.owner_digest == task.owner_digest and task.task_id not in contexts
@pytest.mark.parametrize("case", ["unavailable", "error", "object", "tenant", "digest", "shape",
                                  "rollback"])
async def test_kernel_task_authorizer_fails_closed_on_fence_and_decision_errors(
    stack: sp.MemoryStack, case: str) -> None:
    p, _, task = await _task(stack, "export")
    binding, context = await _binding(stack, task.task_id), Context.from_principal(p)
    fence = FenceStub()
    req = kf.FenceRequirement(context.caller, context.actor_context, context.effective_scopes,
                              "t", NOW)
    if case == "digest":
        fence.fresh_outcome = _decision(req, snapshot_digest="sha256:bad")
    elif case == "rollback":
        fence.outcome, fence.fresh_outcome = _decision(req, fence_epoch=TWO), _decision(
            req, fence_epoch=1)
    else:
        fence.outcome = {"unavailable": kf.FenceUnavailable(), "error": RuntimeError("secret"),
                         "object": object(), "tenant": _decision(req, tenant_id="other"),
                         "shape": kf.FenceDecision(cast(Any, object()))}[case]
    raised = await _raises(Unavailable,
        Kernel(fence).authorize(task=task, binding=binding, context=context, now=NOW))
    if case == "error":
        assert "secret" not in str(raised)
async def test_kernel_task_authorizer_rejects_missing_or_malformed_context(
    stack: sp.MemoryStack) -> None:
    p, _, task = await _task(stack, "export")
    binding = await _binding(stack, task.task_id)
    authorizer, context = Kernel(FenceStub()), Context.from_principal(p)
    await _raises(Unavailable,
        authorizer.authorize(task=task, binding=binding, context=None, now=NOW))
    await _raises(Unavailable,
        _scripted(stack).authorize(task=task, binding=binding, context=None, now=NOW))
    assert _scripted(stack).calls == []
    broken = (replace(context, owner_identity=None), replace(context, effective_scopes=()),
              replace(context, authz_context_hash="sha256:" + "2" * 64),
              replace(context, caller=replace(context.caller, not_after=NOW)),
              replace(context, actor_context=replace(
                  context.actor_context, actor_context_not_after=NOW)))
    for value in broken:
        await _raises(Denied, authorizer.authorize(task=task, binding=binding,
                                                  context=value, now=NOW))
    with pytest.raises(Denied):
        auth.validate_task_binding(task=replace(task, task_id=UUID(int=2)), binding=binding,
                                   context=context, now=NOW)
@pytest.mark.parametrize("deny_at", [2, 3])
async def test_reconciliation_worker_also_rechecks_authorization_before_cleanup(
    stack: sp.MemoryStack, deny_at: int) -> None:
    stack.external.outcomes.append(ExternalCleanup.UNCONFIRMED)
    p, s, task = await _task(stack)
    done = await s.run_once(A, task.task_id, owner="w")
    assert done is not None and done.external_cleanup is ExternalCleanup.UNCONFIRMED
    stack.external.calls.clear()
    _scripted(stack).calls.clear()
    before = await sp.read_events(db(stack))
    _scripted(stack).outcomes.extend([None] * (deny_at - 1) + [Denied()])
    await _raises(Denied, s.run_pending(A, SPACE, owner="reconciler"))
    assert len(_scripted(stack).calls) == deny_at
    assert len(stack.external.calls) == (0 if deny_at == TWO else 1)
    live = await sp.query_scalar(db(stack), f"SELECT count(*) FROM {LEASES} "
        "WHERE task_id=:task_id AND lease_owner=:owner AND finished_at IS NULL",
        task_id=task.task_id, owner="reconciler")
    view = await s.task(p, task.task_id)
    assert live == 1 and view is not None
    assert (_ext(view)["external_cleanup"], await sp.read_events(db(stack))) == (
        "unconfirmed", before)
# fmt: on
