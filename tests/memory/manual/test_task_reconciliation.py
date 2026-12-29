from __future__ import annotations

import asyncio
import sys
from dataclasses import replace
from datetime import timedelta
from importlib import import_module
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from memory.manual.runtime import DATABASE, LOCAL_PASSWORD, MemoryPostgres
from memory.manual.support import (
    CALLER_A,
    CALLER_B,
    NOW,
    MemoryStack,
    caller_only_principal,
    db,
    read_events,
)
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from ars.domains.memory.domain import ExternalCleanup
from ars.domains.memory.domain.errors import StaleLease
from ars.domains.memory.domain.tasks import MemoryTask, ReconciliationLease
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-reconcile"
LEASE_SECONDS = 60
MIGRATION_DIRECTORY = Path(__file__).resolve().parents[3] / "migrations" / "memory"
TWO = 2
CONFIRMED = ExternalCleanup.CONFIRMED
UNCONFIRMED = ExternalCleanup.UNCONFIRMED
LEASE_SQL = (
    "SELECT lease_owner, lease_epoch, finished_at "
    "FROM memory.memory_task_reconciliation_leases WHERE task_id=:task_id"
)
CLEANUP_SQL = "SELECT external_cleanup FROM memory.memory_tasks WHERE task_id=:task_id"
LOCK_LEASE_SQL = (
    "SELECT lease_owner, lease_epoch FROM memory.memory_task_reconciliation_leases "
    "WHERE task_id=:task_id FOR UPDATE NOWAIT"
)


async def _queued_forget(stack: MemoryStack) -> tuple[Any, MemoryTask]:
    p = await caller_only_principal()
    s = stack.services
    await s.spaces.create(p, space_id=SPACE, retention_days=None, idempotency_key="s")
    accepted = await s.consolidation.forget(p, space_id=SPACE, reason="r", idempotency_key="f")
    stack.external.calls.clear()
    return p, accepted.task


async def _unconfirmed(stack: MemoryStack) -> tuple[Any, MemoryTask]:
    principal, task = await _queued_forget(stack)
    stack.external.outcomes.append(UNCONFIRMED)
    done = await stack.services.consolidation.run_once(CALLER_A, task.task_id, owner="i")
    assert done is not None and done.external_cleanup is UNCONFIRMED
    stack.external.calls.clear()
    return principal, done


async def _pending(stack: MemoryStack, owner: str, *, lease_seconds: int = LEASE_SECONDS) -> int:
    return await stack.services.consolidation.run_pending(
        CALLER_A, SPACE, owner=owner, lease_seconds=lease_seconds
    )


async def test_queued_confirmed_is_terminal(stack: MemoryStack) -> None:
    principal, task = await _queued_forget(stack)
    pytest.raises(ValueError, replace, task, external_cleanup=CONFIRMED)
    stack.external.outcomes.extend([CONFIRMED, UNCONFIRMED])
    events_before = await read_events(db(stack))
    assert await _pending(stack, "r1") == 1
    assert len(stack.external.calls) == 1 and await _cleanup(stack, task.task_id) == "confirmed"
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_epoch"] == 1 and row["finished_at"] is not None
    view: Any = await stack.services.consolidation.task(principal, task.task_id)
    assert view is not None and view["status"] == "succeeded" and "started_at" not in view
    extension = view["extensions"]["com.omniagent.ars/memory"]
    assert extension["external_cleanup"] == "confirmed" and extension["compliance"] == "compliant"
    events_after = await read_events(db(stack))
    assert len(events_after) == len(events_before) + 1
    assert events_after[-1]["payload"]["reconciled_by"] == "r1"
    assert events_after[-1]["payload"]["status"] == "succeeded"
    run = stack.services.consolidation.run_once
    assert await _pending(stack, "l") == 0 and await run(CALLER_A, task.task_id, owner="l") is None
    assert len(stack.external.calls) == 1 and await read_events(db(stack)) == events_after


async def test_live_lease_fenced(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch) -> None:
    principal, task = await _queued_forget(stack)
    calls, entered, release = _blocking(stack, monkeypatch, (UNCONFIRMED, CONFIRMED))
    run = stack.services.consolidation.run_once
    first = asyncio.create_task(run(CALLER_A, task.task_id, owner="w", lease_seconds=5))
    await asyncio.wait_for(entered.wait(), timeout=1)
    events_after_reconcile: Any = None
    try:
        assert await _pending(stack, "reconciler-1") == 0 and len(calls) == 1
        stack.clock.advance(timedelta(seconds=6))
        assert await _pending(stack, "reconciler-2") == 1 and len(calls) == TWO
        row = await _lease_row(stack, task.task_id)
        assert row is not None and row["lease_owner"] == "reconciler-2"
        assert row["lease_epoch"] == 1 and row["finished_at"] is not None
        events_after_reconcile = await read_events(db(stack))
    finally:
        release.set()
        outcome = (await asyncio.gather(first, return_exceptions=True))[0]
    assert isinstance(outcome, StaleLease) and await _cleanup(stack, task.task_id) == "confirmed"
    view: Any = await stack.services.consolidation.task(principal, task.task_id)
    assert view is not None and view["status"] == "succeeded"
    extension = view["extensions"]["com.omniagent.ars/memory"]
    assert extension["external_cleanup"] == "confirmed" and extension["compliance"] == "compliant"
    assert await read_events(db(stack)) == events_after_reconcile


def _uow(stack: MemoryStack) -> PostgresMemoryUnitOfWork:
    return PostgresMemoryUnitOfWork(db(stack).app_factory)


async def _lease_row(stack: MemoryStack, task_id: UUID) -> Any:
    async with db(stack).admin_engine.connect() as connection:
        result = await connection.execute(text(LEASE_SQL), {"task_id": task_id})
        return result.mappings().one_or_none()


async def _cleanup(stack: MemoryStack, task_id: UUID) -> str:
    async with db(stack).admin_engine.connect() as connection:
        value = await connection.scalar(text(CLEANUP_SQL), {"task_id": task_id})
    assert isinstance(value, str)
    return value


def _blocking(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, outcomes: Any) -> Any:
    first, later = outcomes
    calls, entered, release = [], asyncio.Event(), asyncio.Event()

    async def forget(*args: Any, space_id: str, item_ids: Any) -> ExternalCleanup:
        calls.append(space_id)
        if len(calls) == 1:
            entered.set()
            await release.wait()
            return first
        return later

    monkeypatch.setattr(stack.external, "forget", forget)
    return calls, entered, release


async def test_claim_scope_clamp_and_renew(stack: MemoryStack) -> None:
    _, task = await _unconfirmed(stack)
    uow, tid = _uow(stack), task.task_id
    stack.clock.current = task.deadline_at - timedelta(minutes=30)
    now = stack.clock.now()
    async with uow(CALLER_B) as tx:
        other = await tx.tasks.claim_reconciliation(CALLER_B, tid, owner="other", now=now)
    assert other is None
    async with uow(CALLER_A) as tx:
        claim = tx.tasks.claim_reconciliation
        lease = await claim(CALLER_A, tid, owner="reconciler-1", now=now, lease_seconds=3600)
    assert lease is not None and lease.epoch == 1 and lease.lease_expires_at == task.deadline_at
    stack.clock.advance(timedelta(minutes=1))
    now = stack.clock.now()
    async with uow(CALLER_A) as tx:
        renew = tx.tasks.renew_reconciliation
        renewed = await renew(CALLER_A, lease, owner="reconciler-1", now=now, lease_seconds=30)
    assert renewed.lease_expires_at == lease.lease_expires_at
    assert renewed.heartbeat_at == now and renewed.epoch == 1
    for current, owner, seconds in ((lease, "wrong", 30), (renewed, "reconciler-1", 60)):
        if current is renewed:
            stack.clock.current = renewed.lease_expires_at
            now = stack.clock.now()
        with pytest.raises(StaleLease):
            async with uow(CALLER_A) as tx:
                renew = tx.tasks.renew_reconciliation
                await renew(CALLER_A, current, owner=owner, now=now, lease_seconds=seconds)


@pytest.mark.parametrize(
    "changes",
    [
        {"epoch": 0},
        {"lease_expires_at": NOW},
        {"lease_expires_at": NOW + timedelta(seconds=121)},
        {
            "lease_expires_at": NOW + timedelta(seconds=3601),
            "deadline_at": NOW + timedelta(seconds=4000),
        },
        {"heartbeat_at": NOW - timedelta(seconds=1)},
        {"finished_at": NOW - timedelta(seconds=1)},
    ],
)
async def test_reconciliation_lease_domain_rejects_invalid_windows(changes: dict[str, Any]) -> None:
    lease = ReconciliationLease(
        CALLER_A,
        SPACE,
        uuid4(),
        "reconciler-1",
        1,
        NOW,
        NOW + timedelta(seconds=60),
        NOW,
        NOW + timedelta(seconds=120),
        None,
    )
    with pytest.raises(ValueError):
        replace(lease, **changes)


@pytest.mark.parametrize("mode", ["task", "reconciliation"])
async def test_delayed_renew_is_fenced_by_other_lease(stack: MemoryStack, mode: str) -> None:
    _, task = await _queued_forget(stack)
    uow, tid = _uow(stack), task.task_id
    async with uow(CALLER_A) as tx:
        claim = tx.tasks.claim if mode == "task" else tx.tasks.claim_reconciliation
        first: Any = await claim(CALLER_A, tid, owner="w", now=NOW, lease_seconds=5)
    assert first is not None and first.lease_expires_at is not None
    after = first.lease_expires_at + timedelta(seconds=1)
    async with uow(CALLER_A) as tx:
        claim = tx.tasks.claim_reconciliation if mode == "task" else tx.tasks.claim
        other = await claim(CALLER_A, tid, owner="w", now=after)
    assert other is not None
    with pytest.raises(StaleLease):
        async with uow(CALLER_A) as tx:
            renew = tx.tasks.renew if mode == "task" else tx.tasks.renew_reconciliation
            await renew(CALLER_A, first, owner="w", now=NOW + timedelta(seconds=4))


@pytest.mark.parametrize("mode", ["live_duplicate", "expired", "cancelled"])
async def test_lease_modes(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    principal, task = await _unconfirmed(stack)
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
        row = await _lease_row(stack, task.task_id)
        assert row is not None and row["lease_epoch"] == 1 and row["finished_at"] is not None
        assert await _cleanup(stack, task.task_id) == "confirmed"
        view: Any = await stack.services.consolidation.task(principal, task.task_id)
        assert view["status"] == "succeeded"
        return
    if mode == "expired":
        stack.clock.advance(timedelta(seconds=6))
        assert await _pending(stack, "r2") == 1 and len(calls) == TWO
        events_after = await read_events(db(stack))
        assert len(events_after) == len(events_before) + 1
        assert events_after[-1]["payload"]["reconciled_by"] == "r2"
        release.set()
        with pytest.raises(StaleLease):
            await first
        row = await _lease_row(stack, task.task_id)
        assert row is not None and row["lease_owner"] == "r2" and row["lease_epoch"] == TWO
        assert await _cleanup(stack, task.task_id) == "confirmed"
        assert await read_events(db(stack)) == events_after
        return
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_owner"] == "reconciler-1" and row["finished_at"] is None
    assert await _cleanup(stack, task.task_id) == "unconfirmed"
    stack.clock.advance(timedelta(seconds=6))
    assert await _pending(stack, "reconciler-2") == 1
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_epoch"] == TWO and row["finished_at"] is not None
    assert await _cleanup(stack, task.task_id) == "confirmed"


async def test_unconfirmed_task_is_reconciled_only_before_deadline(stack: MemoryStack) -> None:
    _, task = await _unconfirmed(stack)
    stack.external.outcomes.extend([UNCONFIRMED, UNCONFIRMED])
    assert await _pending(stack, "r1") == 1 and len(stack.external.calls) == 1
    assert await _cleanup(stack, task.task_id) == "unconfirmed"
    assert await _pending(stack, "r2") == 1 and len(stack.external.calls) == TWO
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_epoch"] == TWO and row["finished_at"] is not None
    stack.clock.current = task.deadline_at
    assert await _pending(stack, "r3") == 0 and len(stack.external.calls) == TWO


async def test_pending_continues_after_stale_task(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, task = await _queued_forget(stack)
    later = replace(task, task_id=uuid4(), created_at=NOW + timedelta(seconds=1))
    later = replace(later, updated_at=later.created_at)
    async with _uow(stack)(CALLER_A) as tx:
        await tx.tasks.insert(later)
    calls, entered, release = _blocking(stack, monkeypatch, (UNCONFIRMED, CONFIRMED))
    first = asyncio.create_task(_pending(stack, "r1", lease_seconds=5))
    await asyncio.wait_for(entered.wait(), timeout=1)
    stack.clock.advance(timedelta(seconds=6))
    release.set()
    with pytest.raises(StaleLease):
        await first
    assert len(calls) == TWO and await _cleanup(stack, task.task_id) == "pending_reconciliation"
    assert await _cleanup(stack, later.task_id) == "confirmed"


@pytest.mark.parametrize("mode", ["finish_commit", "cas_miss"])
async def test_finish_fence(stack: MemoryStack, monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    _, task = await _unconfirmed(stack)
    uow = _uow(stack)
    tid = task.task_id
    async with uow(CALLER_A) as tx:
        lease = await tx.tasks.claim_reconciliation(CALLER_A, tid, owner="r1", now=NOW)
    assert lease is not None
    if mode == "cas_miss":
        with pytest.raises(StaleLease):
            async with uow(CALLER_A) as tx:
                monkeypatch.setattr(tx.tasks, "_one", AsyncMock(return_value=None))
                commit = tx.tasks.finish_reconciliation
                await commit(CALLER_A, lease, owner="r1", now=NOW, external_cleanup=CONFIRMED)
        row = await _lease_row(stack, task.task_id)
        assert row and row["finished_at"] is None and await _cleanup(stack, tid) == "unconfirmed"
        async with uow(CALLER_A) as tx:
            set_cleanup = tx.tasks.set_external_cleanup
            await set_cleanup(CALLER_A, tid, external_cleanup=UNCONFIRMED, now=NOW)
        assert await _cleanup(stack, tid) == "unconfirmed"
        return

    async def contender() -> ReconciliationLease | None:
        async with uow(CALLER_A) as tx:
            return await tx.tasks.claim_reconciliation(CALLER_A, tid, owner="r2", now=NOW)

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
    claiming = asyncio.create_task(contender())
    await asyncio.sleep(0.05)
    finish.set()
    assert (await finishing).external_cleanup is CONFIRMED and await claiming is None
    assert await _cleanup(stack, task.task_id) == "confirmed"


async def test_database_constraint_rollback(stack: MemoryStack) -> None:
    _, task = await _unconfirmed(stack)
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
