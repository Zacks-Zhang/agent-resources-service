from __future__ import annotations

import asyncio
import sys
from dataclasses import replace
from datetime import timedelta
from importlib import import_module
from pathlib import Path
from typing import Any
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
SECOND_EPOCH = 2
TWO_CALLS = 2
INVALID_LEASE_SECONDS = (True, False, 0, -1, 3601, 1.5, "60", None)


async def _unconfirmed(stack: MemoryStack) -> tuple[Any, MemoryTask]:
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-reconcile"
    )
    stack.external.outcomes.append(ExternalCleanup.UNCONFIRMED)
    accepted = await stack.services.consolidation.forget(
        principal,
        space_id=SPACE,
        reason="reconcile",
        idempotency_key="forget-reconcile",
    )
    done = await stack.services.consolidation.run_once(
        CALLER_A, accepted.task.task_id, owner="initial-worker"
    )
    assert done is not None and done.external_cleanup is ExternalCleanup.UNCONFIRMED
    stack.external.calls.clear()
    return principal, done


def _uow(stack: MemoryStack) -> PostgresMemoryUnitOfWork:
    return PostgresMemoryUnitOfWork(db(stack).app_factory)


async def _lease_row(stack: MemoryStack, task_id: UUID) -> Any:
    async with db(stack).admin_engine.connect() as connection:
        return (
            (
                await connection.execute(
                    text(
                        "SELECT lease_owner, lease_epoch, acquired_at, lease_expires_at, "
                        "heartbeat_at, deadline_at, finished_at "
                        "FROM memory.memory_task_reconciliation_leases WHERE task_id=:task_id"
                    ),
                    {"task_id": task_id},
                )
            )
            .mappings()
            .one_or_none()
        )


async def _cleanup(stack: MemoryStack, task_id: UUID) -> str:
    async with db(stack).admin_engine.connect() as connection:
        value = await connection.scalar(
            text("SELECT external_cleanup FROM memory.memory_tasks WHERE task_id=:task_id"),
            {"task_id": task_id},
        )
    assert isinstance(value, str)
    return value


def _install_provider(
    stack: MemoryStack,
    monkeypatch: pytest.MonkeyPatch,
    controls: tuple[list[str], asyncio.Event, asyncio.Event],
    outcomes: tuple[ExternalCleanup, ExternalCleanup],
) -> None:
    calls, entered, release = controls
    first, later = outcomes

    async def forget(*args: Any, space_id: str, item_ids: Any) -> ExternalCleanup:
        calls.append(space_id)
        if len(calls) == 1:
            entered.set()
            await release.wait()
            return first
        return later

    monkeypatch.setattr(stack.external, "forget", forget)


@pytest.mark.parametrize("lease_seconds", INVALID_LEASE_SECONDS)
async def test_run_pending_rejects_invalid_lease_seconds(
    stack: MemoryStack, lease_seconds: Any
) -> None:
    _, task = await _unconfirmed(stack)
    with pytest.raises(ValueError, match="lease_seconds"):
        await stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-1", lease_seconds=lease_seconds
        )
    assert await _cleanup(stack, task.task_id) == "unconfirmed"
    assert await _lease_row(stack, task.task_id) is None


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
        caller=CALLER_A,
        space_id=SPACE,
        task_id=uuid4(),
        owner="reconciler-1",
        epoch=1,
        acquired_at=NOW,
        lease_expires_at=NOW + timedelta(seconds=60),
        heartbeat_at=NOW,
        deadline_at=NOW + timedelta(seconds=120),
        finished_at=None,
    )
    with pytest.raises(ValueError):
        replace(lease, **changes)


async def test_claim_is_caller_scoped_and_clamped_then_renew_uses_cas(
    stack: MemoryStack,
) -> None:
    _, task = await _unconfirmed(stack)
    uow = _uow(stack)
    stack.clock.current = task.deadline_at - timedelta(minutes=30)
    async with uow(CALLER_B) as tx:
        assert (
            await tx.tasks.claim_reconciliation(
                CALLER_B, task.task_id, owner="other", now=stack.clock.now(), lease_seconds=60
            )
            is None
        )
    async with uow(CALLER_A) as tx:
        lease = await tx.tasks.claim_reconciliation(
            CALLER_A, task.task_id, owner="reconciler-1", now=stack.clock.now(), lease_seconds=3600
        )
    assert lease is not None and lease.epoch == 1
    assert lease.lease_expires_at == task.deadline_at
    stack.clock.advance(timedelta(minutes=1))
    async with uow(CALLER_A) as tx:
        renewed = await tx.tasks.renew_reconciliation(
            CALLER_A, lease, owner="reconciler-1", now=stack.clock.now(), lease_seconds=30
        )
    assert renewed.lease_expires_at == lease.lease_expires_at
    assert renewed.heartbeat_at == stack.clock.now() and renewed.epoch == 1
    with pytest.raises(StaleLease):
        async with uow(CALLER_A) as tx:
            await tx.tasks.renew_reconciliation(
                CALLER_A, lease, owner="wrong", now=stack.clock.now(), lease_seconds=30
            )
    stack.clock.current = renewed.lease_expires_at
    with pytest.raises(StaleLease):
        async with uow(CALLER_A) as tx:
            await tx.tasks.renew_reconciliation(
                CALLER_A, renewed, owner="reconciler-1", now=stack.clock.now(), lease_seconds=60
            )


async def test_claim_commits_before_provider_and_live_duplicate_is_blocked(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    principal, task = await _unconfirmed(stack)
    calls, entered, release = [], asyncio.Event(), asyncio.Event()
    _install_provider(
        stack,
        monkeypatch,
        (calls, entered, release),
        (ExternalCleanup.CONFIRMED, ExternalCleanup.CONFIRMED),
    )
    first = asyncio.create_task(
        stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-1", lease_seconds=5
        )
    )
    await asyncio.wait_for(entered.wait(), timeout=1)
    async with db(stack).admin_engine.connect() as connection, connection.begin():
        row = (
            await connection.execute(
                text(
                    "SELECT lease_owner, lease_epoch FROM "
                    "memory.memory_task_reconciliation_leases "
                    "WHERE task_id=:task_id FOR UPDATE NOWAIT"
                ),
                {"task_id": task.task_id},
            )
        ).one()
    assert tuple(row) == ("reconciler-1", 1)
    second = await asyncio.wait_for(
        stack.services.consolidation.run_pending(CALLER_A, SPACE, owner="reconciler-2"), timeout=1
    )
    assert second == 0 and len(calls) == 1
    release.set()
    assert await first == 1
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_epoch"] == 1 and row["finished_at"] is not None
    assert await _cleanup(stack, task.task_id) == "confirmed"
    view = await stack.services.consolidation.task(principal, task.task_id)
    assert view is not None and view["status"] == "succeeded"


async def test_expired_lease_reclaim_rejects_late_old_owner(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, task = await _unconfirmed(stack)
    calls, entered, release = [], asyncio.Event(), asyncio.Event()
    _install_provider(
        stack,
        monkeypatch,
        (calls, entered, release),
        (ExternalCleanup.UNCONFIRMED, ExternalCleanup.CONFIRMED),
    )
    events_before = await read_events(db(stack))
    first = asyncio.create_task(
        stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-1", lease_seconds=5
        )
    )
    await asyncio.wait_for(entered.wait(), timeout=1)
    stack.clock.advance(timedelta(seconds=6))
    assert (
        await stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-2", lease_seconds=60
        )
        == 1
    )
    assert len(calls) == TWO_CALLS
    events_after = await read_events(db(stack))
    assert len(events_after) == len(events_before) + 1
    assert events_after[-1]["payload"]["reconciled_by"] == "reconciler-2"
    release.set()
    with pytest.raises(StaleLease):
        await first
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_owner"] == "reconciler-2"
    assert row["lease_epoch"] == SECOND_EPOCH
    assert await _cleanup(stack, task.task_id) == "confirmed"
    assert await read_events(db(stack)) == events_after


async def test_cancelled_worker_before_provider_return_is_recoverable(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, task = await _unconfirmed(stack)
    calls, entered, release = [], asyncio.Event(), asyncio.Event()
    _install_provider(
        stack,
        monkeypatch,
        (calls, entered, release),
        (ExternalCleanup.CONFIRMED, ExternalCleanup.CONFIRMED),
    )
    first = asyncio.create_task(
        stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-1", lease_seconds=5
        )
    )
    await asyncio.wait_for(entered.wait(), timeout=1)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_owner"] == "reconciler-1" and row["finished_at"] is None
    assert await _cleanup(stack, task.task_id) == "unconfirmed"
    stack.clock.advance(timedelta(seconds=6))
    assert (
        await stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-2", lease_seconds=60
        )
        == 1
    )
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_epoch"] == SECOND_EPOCH
    assert row["finished_at"] is not None
    assert await _cleanup(stack, task.task_id) == "confirmed"


async def test_provider_error_keeps_task_and_live_lease_recoverable(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, task = await _unconfirmed(stack)
    calls: list[str] = []

    async def forget(*args: Any, space_id: str, item_ids: Any) -> ExternalCleanup:
        calls.append(space_id)
        if len(calls) == 1:
            raise RuntimeError("provider failed")
        return ExternalCleanup.CONFIRMED

    monkeypatch.setattr(stack.external, "forget", forget)
    with pytest.raises(RuntimeError, match="provider failed"):
        await stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-1", lease_seconds=5
        )
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_owner"] == "reconciler-1" and row["finished_at"] is None
    assert await _cleanup(stack, task.task_id) == "unconfirmed"
    stack.clock.advance(timedelta(seconds=6))
    assert (
        await stack.services.consolidation.run_pending(
            CALLER_A, SPACE, owner="reconciler-2", lease_seconds=60
        )
        == 1
    )
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_epoch"] == SECOND_EPOCH
    assert await _cleanup(stack, task.task_id) == "confirmed"


async def test_unconfirmed_task_is_reconciled_only_before_deadline(stack: MemoryStack) -> None:
    _, task = await _unconfirmed(stack)
    stack.external.outcomes.extend([ExternalCleanup.UNCONFIRMED, ExternalCleanup.UNCONFIRMED])
    assert await stack.services.consolidation.run_pending(CALLER_A, SPACE, owner="r1") == 1
    calls_after_first = len(stack.external.calls)
    assert calls_after_first == 1 and await _cleanup(stack, task.task_id) == "unconfirmed"
    assert await stack.services.consolidation.run_pending(CALLER_A, SPACE, owner="r2") == 1
    assert len(stack.external.calls) == TWO_CALLS
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["lease_epoch"] == SECOND_EPOCH
    assert row["finished_at"] is not None
    stack.clock.current = task.deadline_at
    assert await stack.services.consolidation.run_pending(CALLER_A, SPACE, owner="r3") == 0
    assert len(stack.external.calls) == TWO_CALLS


async def test_database_constraint_rolls_back_invalid_reconciliation_lease(
    stack: MemoryStack,
) -> None:
    _, task = await _unconfirmed(stack)
    invalid = [(0, NOW + timedelta(seconds=30)), (1, task.deadline_at + timedelta(seconds=1))]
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
                    {
                        "tenant_id": CALLER_A.tenant_id,
                        "caller_id": CALLER_A.caller_id,
                        "space_id": SPACE,
                        "task_id": task.task_id,
                        "epoch": epoch,
                        "now": NOW,
                        "expires": expires,
                        "deadline": task.deadline_at,
                    },
                )
    assert await _lease_row(stack, task.task_id) is None


async def test_finish_rolls_back_when_task_cas_misses(
    stack: MemoryStack, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, task = await _unconfirmed(stack)
    uow = _uow(stack)
    async with uow(CALLER_A) as tx:
        lease = await tx.tasks.claim_reconciliation(
            CALLER_A, task.task_id, owner="reconciler-1", now=NOW, lease_seconds=60
        )
    assert lease is not None

    async def missing_task(*args: Any) -> None:
        del args

    with pytest.raises(StaleLease):
        async with uow(CALLER_A) as tx:
            monkeypatch.setattr(tx.tasks, "_one", missing_task)
            await tx.tasks.finish_reconciliation(
                CALLER_A,
                lease,
                owner="reconciler-1",
                now=NOW,
                external_cleanup=ExternalCleanup.CONFIRMED,
            )
    row = await _lease_row(stack, task.task_id)
    assert row is not None and row["finished_at"] is None
    assert await _cleanup(stack, task.task_id) == "unconfirmed"
    async with uow(CALLER_A) as tx:
        await tx.tasks.set_external_cleanup(
            CALLER_A, task.task_id, external_cleanup=ExternalCleanup.CONFIRMED, now=NOW
        )
    assert await _cleanup(stack, task.task_id) == "confirmed"


def _run_migrator(postgres: MemoryPostgres) -> int:
    url = f"postgresql://memory_migrator:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{DATABASE}"
    arguments = ["--domain=memory", "--phase=expand", "--revision=3"]
    arguments += [f"--directory={MIGRATION_DIRECTORY}", f"--database-url={url}"]
    sys.path.insert(0, str(MIGRATION_DIRECTORY.parent.parent))
    return import_module("migrations._runner.runner").main(arguments)


async def test_reconciliation_migration_is_idempotent(memory_postgres: MemoryPostgres) -> None:
    assert _run_migrator(memory_postgres) == 0
    assert _run_migrator(memory_postgres) == 0
    async with memory_postgres.admin_engine.connect() as connection:
        rows = tuple(
            await connection.execute(
                text(
                    "SELECT phase, revision, file_name FROM memory._ars_migration_history "
                    "WHERE phase='expand' AND revision='3'"
                )
            )
        )
    assert rows == (("expand", "3", "0003_task_reconciliation_leases.expand.sql"),)
