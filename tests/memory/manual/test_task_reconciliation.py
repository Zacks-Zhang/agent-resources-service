import asyncio
import sys
from dataclasses import replace
from datetime import datetime, timedelta
from functools import partial
from importlib import import_module
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from memory.manual.runtime import DATABASE, LOCAL_PASSWORD, MemoryPostgres
from memory.manual.support import CALLER_A, CALLER_B, NOW, MemoryStack

# isort: split
from memory.manual.support import caller_only_principal, db, read_events
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from ars.domains.memory.domain import ExternalCleanup, TaskStatus
from ars.domains.memory.domain.errors import StaleLease
from ars.domains.memory.domain.task_authorization import TaskAuthorizationBinding
from ars.domains.memory.domain.tasks import MemoryTask, ReconciliationLease
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-reconcile"
MIGRATION_DIRECTORY = Path(__file__).resolve().parents[3] / "migrations" / "memory"
TWO = 2
CONFIRMED = ExternalCleanup.CONFIRMED
UNCONFIRMED = ExternalCleanup.UNCONFIRMED
ONE, FOUR, FIVE, SIX = (timedelta(seconds=n) for n in (1, 4, 5, 6))
MINUTE, HALF_HOUR = timedelta(minutes=1), timedelta(minutes=30)
LEASE_SQL = (
    "SELECT lease_owner, lease_epoch, lease_expires_at, heartbeat_at, finished_at "
    "FROM memory.memory_task_reconciliation_leases WHERE task_id=:task_id"
)
CLEANUP_SQL = "SELECT external_cleanup FROM memory.memory_tasks WHERE task_id=:task_id"
SPACE_LOCK_SQL = "SELECT 1 FROM memory.memory_spaces WHERE space_id=:space_id FOR UPDATE"
SPACE_WAIT_SQL = (
    "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
    "AND state='active' AND wait_event_type='Lock'"
)
LOCK_LEASE_SQL = (
    "SELECT lease_owner, lease_epoch FROM memory.memory_task_reconciliation_leases "
    "WHERE task_id=:task_id FOR UPDATE NOWAIT"
)
CALL_METHODS = ("claim", "renew", "claim_reconciliation", "renew_reconciliation")
# fmt: off
LEASE_MUTATIONS = (
    {"epoch": 0}, {"lease_expires_at": NOW}, {"lease_expires_at": NOW + timedelta(seconds=121)},
    {"lease_expires_at": NOW + timedelta(seconds=3601),
     "deadline_at": NOW + timedelta(seconds=4000)},
    {"heartbeat_at": NOW - ONE}, {"finished_at": NOW - ONE},
)
# fmt: on


async def _forget(stack: MemoryStack, *, run: bool = False) -> tuple[Any, MemoryTask]:
    p, s = await caller_only_principal(), stack.services
    await s.spaces.create(p, space_id=SPACE, retention_days=None, idempotency_key="s")
    task = (await s.consolidation.forget(p, space_id=SPACE, reason="r", idempotency_key="f")).task
    stack.external.calls.clear()
    if run:
        stack.external.outcomes.append(UNCONFIRMED)
        task = await s.consolidation.run_once(CALLER_A, task.task_id, owner="i")
        assert task is not None and task.external_cleanup is UNCONFIRMED
        stack.external.calls.clear()
    return p, task


async def _pending(stack: MemoryStack, owner: str, *, lease_seconds: int = 60) -> int:
    return await stack.services.consolidation.run_pending(
        CALLER_A, SPACE, owner=owner, lease_seconds=lease_seconds
    )


async def _call(stack, value, **kw):
    scope, owner, now = kw.pop("scope", CALLER_A), kw.pop("owner", "w"), kw.pop("now", NOW)
    seconds = kw.pop("s", 60)
    async with _uow(stack)(scope) as tx:
        method = CALL_METHODS[kw.pop("renew", False) + 2 * kw.pop("rc", False)]
        op = getattr(tx.tasks, method)
        return await op(scope, value, owner=owner, now=now, lease_seconds=seconds)


@pytest.mark.parametrize("mode", ["queued_confirmed", "live_fenced"])
async def test_run_pending_terminality(stack, monkeypatch, mode):
    principal, task = await _forget(stack)
    tid, run = task.task_id, stack.services.consolidation.run_once
    if mode == "queued_confirmed":
        pytest.raises(ValueError, replace, task, external_cleanup=CONFIRMED)
        stack.external.outcomes.extend([CONFIRMED, UNCONFIRMED])
        events_before = await read_events(db(stack))
        assert await _pending(stack, "r1") == 1 and len(stack.external.calls) == 1
        await _check(stack, tid, epoch=1, done=True, cleanup="confirmed")
        events_after = await read_events(db(stack))
        assert len(events_after) == len(events_before) + 1
        assert events_after[-1]["payload"]["reconciled_by"] == "r1"
        assert events_after[-1]["payload"]["status"] == "succeeded"
        assert await _pending(stack, "l") == 0 and await run(CALLER_A, tid, owner="l") is None
        assert len(stack.external.calls) == 1 and await read_events(db(stack)) == events_after
    else:
        calls, entered, release = _blocking(stack, monkeypatch, (UNCONFIRMED, CONFIRMED))
        first = asyncio.create_task(run(CALLER_A, tid, owner="w", lease_seconds=5))
        await asyncio.wait_for(entered.wait(), timeout=1)
        try:
            assert await _pending(stack, "reconciler-1") == 0 and len(calls) == 1
            stack.clock.advance(SIX)
            assert await _pending(stack, "reconciler-2") == 1 and len(calls) == TWO
            await _check(stack, tid, owner="reconciler-2", epoch=1, done=True, cleanup="confirmed")
            events_after_reconcile = await read_events(db(stack))
        finally:
            release.set()
            outcome = (await asyncio.gather(first, return_exceptions=True))[0]
        assert isinstance(outcome, StaleLease)
    view: Any = await stack.services.consolidation.task(principal, tid)
    assert view is not None and view["status"] == "succeeded"
    assert mode != "queued_confirmed" or "started_at" not in view
    extension = view["extensions"]["com.omniagent.ars/memory"]
    assert extension["external_cleanup"] == "confirmed" and extension["compliance"] == "compliant"
    if mode == "live_fenced":
        assert await read_events(db(stack)) == events_after_reconcile


def _uow(stack: MemoryStack) -> PostgresMemoryUnitOfWork:
    return PostgresMemoryUnitOfWork(db(stack).app_factory)


async def _lease_row(stack: MemoryStack, task_id: UUID) -> Any:
    async with db(stack).admin_engine.connect() as connection:
        result = await connection.execute(text(LEASE_SQL), {"task_id": task_id})
        return result.mappings().one_or_none()


async def _cleanup(stack: MemoryStack, task_id: UUID) -> str:
    async with db(stack).admin_engine.connect() as connection:
        return await connection.scalar(text(CLEANUP_SQL), {"task_id": task_id})


async def _check(stack, tid, **expect):
    row = await _lease_row(stack, tid)
    assert row is not None
    for key, expected in expect.items():
        actual = (
            await _cleanup(stack, tid)
            if key == "cleanup"
            else (row["finished_at"] is not None if key == "done" else row[f"lease_{key}"])
        )
        assert actual == expected


def _blocking(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, outcomes: Any) -> Any:
    calls, entered, release = [], asyncio.Event(), asyncio.Event()

    async def forget(*args: Any, space_id: str, item_ids: Any) -> ExternalCleanup:
        calls.append(space_id)
        if len(calls) > 1:
            return outcomes[1]
        entered.set()
        await release.wait()
        return outcomes[0]

    monkeypatch.setattr(stack.external, "forget", forget)
    return calls, entered, release


async def _advance_on_space_wait(stack: MemoryStack, operation: Any, at: datetime) -> Any:
    async with db(stack).admin_engine.connect() as locked, locked.begin():
        await locked.execute(text(SPACE_LOCK_SQL), {"space_id": SPACE})
        task = asyncio.create_task(operation)
        async with db(stack).admin_engine.connect() as probe, asyncio.timeout(5):
            while not await probe.scalar(text(SPACE_WAIT_SQL)):
                await probe.rollback()
                await asyncio.sleep(0.01)
        stack.clock.current = at
    return await task


async def _assert_fail_closed(stack: MemoryStack, task_id: UUID, before: Any, at: Any) -> None:
    async with _uow(stack)(CALLER_A) as tx:
        s = await tx.tasks.get(CALLER_A, task_id)
    assert s is not None
    assert s.status is TaskStatus.FAILED and s.error_code == "lease_deadline_exceeded"
    assert s.lease_owner is None and s.acquired_at is None and s.lease_expires_at is None
    assert s.heartbeat_at is None and s.finished_at == at and s.updated_at == at
    e = await read_events(db(stack))
    assert len(e) == len(before) + 1 and e[-1]["occurred_at"] == at
    assert e[-1]["payload"]["status"] == "failed"


@pytest.mark.parametrize("mode", ["claim", "task_renew", "reconciliation_renew"])
async def test_lock_waited_clock(stack: MemoryStack, mode: str) -> None:
    services = stack.services.consolidation
    if mode == "claim":
        _, task = await _forget(stack)
        before = await read_events(db(stack))
        operation = services.run_once(CALLER_A, task.task_id, owner="w", lease_seconds=60)
    elif mode == "task_renew":
        _, task = await _forget(stack)
        claimed = await _call(stack, task.task_id, now=task.deadline_at - FIVE)
        assert claimed is not None and claimed.lease_expires_at == task.deadline_at
        before = await read_events(db(stack))
        operation = services.renew(CALLER_A, claimed, owner="w", lease_seconds=60)
    else:
        _, task = await _forget(stack, run=True)
        lease = await _call(stack, task.task_id, rc=True, owner="r", now=task.deadline_at - FIVE)
        assert lease is not None and lease.lease_expires_at == task.deadline_at
        before_lease = await _lease_row(stack, task.task_id)
        assert before_lease is not None
        operation = _call(stack, lease, renew=True, rc=True, owner="r", now=stack.clock.now)
    stack.clock.current = task.deadline_at - ONE
    late = task.deadline_at + ONE
    if mode == "claim":
        result = await _advance_on_space_wait(stack, operation, late)
        assert result is None and stack.external.calls == []
        await _assert_fail_closed(stack, task.task_id, before, late)
        return
    with pytest.raises(StaleLease):
        await _advance_on_space_wait(stack, operation, late)
    if mode == "task_renew":
        await _assert_fail_closed(stack, task.task_id, before, late)
    else:
        assert dict(await _lease_row(stack, task.task_id)) == dict(before_lease)


@pytest.mark.parametrize("mode", ["scope", "delayed_task", "delayed_rc", "deadline"])
async def test_reconciliation_lease_modes(stack: MemoryStack, mode: str) -> None:
    helper = _forget if mode.startswith("delayed") else partial(_forget, run=True)
    _, task = await helper(stack)
    tid = task.task_id
    if mode == "scope":
        stack.clock.current = task.deadline_at - HALF_HOUR
        now = stack.clock.now()
        assert await _call(stack, tid, rc=True, owner="other", now=now, scope=CALLER_B) is None
        lease = await _call(stack, tid, rc=True, owner="r", now=now, s=3600)
        assert lease is not None and lease.epoch == 1 and lease.lease_expires_at == task.deadline_at
        stack.clock.advance(MINUTE)
        now = stack.clock.now()
        renewed = await _call(stack, lease, renew=True, rc=True, owner="r", now=now, s=30)
        assert renewed.lease_expires_at == lease.lease_expires_at
        assert renewed.heartbeat_at == now and renewed.epoch == 1
        with pytest.raises(StaleLease):
            await _call(stack, lease, renew=True, rc=True, owner="wrong", now=now, s=30)
        stack.clock.current = renewed.lease_expires_at
        with pytest.raises(StaleLease):
            await _call(stack, renewed, renew=True, rc=True, owner="r", now=stack.clock.now)
        return
    if mode.startswith("delayed"):
        rc = mode == "delayed_rc"
        first = await _call(stack, tid, rc=rc, owner="w", now=NOW, s=5)
        assert first is not None and first.lease_expires_at is not None
        after = first.lease_expires_at + ONE
        assert await _call(stack, tid, rc=not rc, now=after) is not None
        with pytest.raises(StaleLease):
            await _call(stack, first, renew=True, rc=rc, now=NOW + FOUR)
        return
    stack.external.outcomes.extend([UNCONFIRMED, UNCONFIRMED])
    assert await _pending(stack, "r1") == 1 and len(stack.external.calls) == 1
    assert await _cleanup(stack, tid) == "unconfirmed"
    assert await _pending(stack, "r2") == 1 and len(stack.external.calls) == TWO
    await _check(stack, tid, epoch=TWO, done=True)
    stack.clock.current = task.deadline_at
    assert await _pending(stack, "r3") == 0 and len(stack.external.calls) == TWO


@pytest.mark.parametrize("changes", LEASE_MUTATIONS)
async def test_reconciliation_lease_domain_rejects_invalid_windows(changes: dict[str, Any]) -> None:
    # fmt: off
    lease = ReconciliationLease(
        CALLER_A, SPACE, uuid4(), "reconciler-1", 1, NOW, NOW + MINUTE,
        NOW, NOW + MINUTE * 2, None,
    )
    # fmt: on
    with pytest.raises(ValueError):
        replace(lease, **changes)


@pytest.mark.parametrize("mode", ["live_duplicate", "expired", "cancelled", "stale_batch"])
async def test_lease_modes(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    if mode == "stale_batch":
        principal, task = await _forget(stack)
        later = replace(task, task_id=uuid4(), created_at=NOW + ONE, updated_at=NOW + ONE)
        async with _uow(stack)(CALLER_A) as tx:
            await tx.tasks.insert(later)
            # fmt: off
            await tx.task_authorizations.insert(TaskAuthorizationBinding.issue(
                subject=principal, space_id=SPACE, task_id=later.task_id, created_at=NOW + ONE))
            # fmt: on
        calls, entered, release = _blocking(stack, monkeypatch, (UNCONFIRMED, CONFIRMED))
        first = asyncio.create_task(_pending(stack, "r1", lease_seconds=5))
        await asyncio.wait_for(entered.wait(), timeout=1)
        stack.clock.advance(SIX)
        release.set()
        with pytest.raises(StaleLease):
            await first
        # fmt: off
        assert len(calls) == TWO \
            and await _cleanup(stack, task.task_id) == "pending_reconciliation" \
            and await _cleanup(stack, later.task_id) == "confirmed"
        # fmt: on
        return
    principal, task = await _forget(stack, run=True)
    tid = task.task_id
    outcomes = (UNCONFIRMED, CONFIRMED) if mode == "expired" else (CONFIRMED, CONFIRMED)
    calls, entered, release = _blocking(stack, monkeypatch, outcomes)
    events_before = await read_events(db(stack))
    first = asyncio.create_task(_pending(stack, "reconciler-1", lease_seconds=5))
    await asyncio.wait_for(entered.wait(), timeout=1)
    if mode == "live_duplicate":
        async with db(stack).admin_engine.connect() as connection, connection.begin():
            row = (await connection.execute(text(LOCK_LEASE_SQL), {"task_id": task.task_id})).one()
        assert tuple(row) == ("reconciler-1", 1)
        second = await asyncio.wait_for(_pending(stack, "reconciler-2"), timeout=1)
        assert second == 0 and len(calls) == 1
        release.set()
        assert await first == 1
        await _check(stack, tid, epoch=1, done=True, cleanup="confirmed")
        view: Any = await stack.services.consolidation.task(principal, task.task_id)
        assert view["status"] == "succeeded"
        return
    if mode == "expired":
        stack.clock.advance(SIX)
        assert await _pending(stack, "r2") == 1 and len(calls) == TWO
        events_after = await read_events(db(stack))
        assert len(events_after) == len(events_before) + 1
        assert events_after[-1]["payload"]["reconciled_by"] == "r2"
        release.set()
        with pytest.raises(StaleLease):
            await first
        await _check(stack, tid, owner="r2", epoch=TWO, done=True, cleanup="confirmed")
        assert await read_events(db(stack)) == events_after
        return
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    await _check(stack, tid, owner="reconciler-1", done=False, cleanup="unconfirmed")
    stack.clock.advance(SIX)
    assert await _pending(stack, "reconciler-2") == 1
    await _check(stack, tid, epoch=TWO, done=True, cleanup="confirmed")


@pytest.mark.parametrize("mode", ["finish_commit", "cas_miss"])
async def test_finish_fence(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    _, task = await _forget(stack, run=True)
    uow = _uow(stack)
    tid = task.task_id
    lease = await _call(stack, tid, rc=True, owner="r1", now=NOW)
    assert lease is not None
    if mode == "cas_miss":
        with pytest.raises(StaleLease):
            async with uow(CALLER_A) as tx:
                monkeypatch.setattr(tx.tasks, "_one", AsyncMock(return_value=None))
                commit = tx.tasks.finish_reconciliation
                await commit(CALLER_A, lease, owner="r1", now=NOW, external_cleanup=CONFIRMED)
        await _check(stack, tid, done=False, cleanup="unconfirmed")
        async with uow(CALLER_A) as tx:
            set_cleanup = tx.tasks.set_external_cleanup
            await set_cleanup(CALLER_A, tid, external_cleanup=UNCONFIRMED, now=NOW)
        assert await _cleanup(stack, tid) == "unconfirmed"
        return

    lease_written, finish = asyncio.Event(), asyncio.Event()

    async def winner() -> MemoryTask:
        async with uow(CALLER_A) as tx:
            original_one = tx.tasks._one

            async def paused(statement: str, params: dict[str, object]) -> MemoryTask | None:
                lease_written.set()
                await finish.wait()
                return await original_one(statement, params)

            monkeypatch.setattr(tx.tasks, "_one", paused)
            commit = tx.tasks.finish_reconciliation
            return await commit(CALLER_A, lease, owner="r1", now=NOW, external_cleanup=CONFIRMED)

    finishing = asyncio.create_task(winner())
    await asyncio.wait_for(lease_written.wait(), timeout=1)
    claiming = asyncio.create_task(_call(stack, tid, rc=True, owner="r2", now=NOW))
    await asyncio.sleep(0.05)
    finish.set()
    assert (await finishing).external_cleanup is CONFIRMED and await claiming is None
    assert await _cleanup(stack, task.task_id) == "confirmed"


async def test_database_constraint_rollback(stack: MemoryStack) -> None:
    _, task = await _forget(stack, run=True)
    invalid = [(0, NOW + timedelta(seconds=30)), (1, task.deadline_at + timedelta(seconds=1))]
    params: dict[str, Any] = {"tenant_id": CALLER_A.tenant_id, "caller_id": CALLER_A.caller_id}
    params |= {"space_id": SPACE, "task_id": task.task_id, "now": NOW, "deadline": task.deadline_at}
    for epoch, expires in invalid:
        with pytest.raises(IntegrityError):
            async with db(stack).admin_engine.begin() as connection:
                await connection.execute(
                    text(
                        "INSERT INTO memory.memory_task_reconciliation_leases "
                        "(tenant_id, caller_id, space_id, task_id, lease_owner, lease_epoch, "
                        "acquired_at, lease_expires_at, heartbeat_at, deadline_at) VALUES "
                        "(:tenant_id, :caller_id, :space_id, :task_id, 'invalid', :epoch, "
                        ":now, :expires, :now, :deadline)"
                    ),
                    params | {"epoch": epoch, "expires": expires},
                )
    assert await _lease_row(stack, task.task_id) is None


def _run_migrator(postgres: MemoryPostgres) -> int:
    url = f"postgresql://memory_migrator:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{DATABASE}"
    arguments = ["--domain=memory", "--phase=expand", "--revision=3"]
    arguments += [f"--directory={MIGRATION_DIRECTORY}", f"--database-url={url}"]
    sys.path.insert(0, str(MIGRATION_DIRECTORY.parent.parent))
    return import_module("migrations._runner.runner").main(arguments)


async def test_reconciliation_migration_is_idempotent(memory_postgres: MemoryPostgres) -> None:
    assert (_run_migrator(memory_postgres), _run_migrator(memory_postgres)) == (0, 0)
    async with memory_postgres.admin_engine.connect() as connection:
        count = await connection.scalar(
            text("SELECT count(*) FROM memory._ars_migration_history WHERE revision='3'")
        )
    assert count == 1
