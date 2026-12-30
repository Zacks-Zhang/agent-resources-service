from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import replace
from datetime import datetime, timedelta
from importlib import import_module
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import asyncpg
import pytest
from memory.manual.runtime import DATABASE, LOCAL_PASSWORD, MemoryPostgres
from memory.manual.support import (
    CALLER_A,
    NOW,
    MemoryStack,
    caller_only_principal,
    db,
    read_events,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from ars.domains.memory.application.task_execution import _Outcome
from ars.domains.memory.domain import TaskStatus
from ars.domains.memory.domain.errors import StaleLease
from ars.domains.memory.domain.tasks import MemoryTask
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork
from ars.domains.memory.infrastructure.tasks import PostgresTaskRepository

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
LEASE_SECONDS = 10
MIGRATION = Path(__file__).resolve().parents[3] / (
    "migrations/memory/0002_task_lease_lifecycle.expand.sql"
)
INVALID_LEASE_SECONDS = (True, False, 0, -1, 3601, 1.5, "60", None)
RUNNING = {
    "status": TaskStatus.RUNNING,
    "attempt": 1,
    "lease_owner": "worker-1",
    "lease_epoch": 1,
    "fencing_epoch": 1,
    "acquired_at": NOW,
    "lease_expires_at": NOW + timedelta(seconds=60),
    "heartbeat_at": NOW,
    "started_at": NOW,
}


async def _queued_task(stack: MemoryStack) -> MemoryTask:
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    accepted = await stack.services.consolidation.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    return accepted.task


def _uow(stack: MemoryStack) -> PostgresMemoryUnitOfWork:
    return PostgresMemoryUnitOfWork(db(stack).app_factory)


async def _claim(
    uow: PostgresMemoryUnitOfWork,
    task_id: UUID,
    *,
    now: datetime = NOW,
    owner: str = "worker-1",
    lease_seconds: int = LEASE_SECONDS,
) -> MemoryTask | None:
    async with uow(CALLER_A) as tx:
        return await tx.tasks.claim(
            CALLER_A, task_id, owner=owner, now=now, lease_seconds=lease_seconds
        )


async def _get_task(uow: PostgresMemoryUnitOfWork, task_id: UUID) -> MemoryTask | None:
    async with uow(CALLER_A) as tx:
        return await tx.tasks.get(CALLER_A, task_id)


async def _run_once(
    stack: MemoryStack, task_id: UUID, *, owner: str = "worker-1", lease_seconds: Any = 60
) -> MemoryTask | None:
    return await stack.services.consolidation.run_once(
        CALLER_A, task_id, owner=owner, lease_seconds=lease_seconds
    )


async def _renew(stack: MemoryStack, task: MemoryTask, *, lease_seconds: int = 60) -> MemoryTask:
    return await stack.services.consolidation.renew(
        CALLER_A, task, owner="worker-1", lease_seconds=lease_seconds
    )


def _assert_failed(task: MemoryTask | None) -> None:
    assert task is not None and task.status is TaskStatus.FAILED
    assert task.error_code == "lease_deadline_exceeded" and task.lease_owner is None


def _assert_one_task_event(
    before: list[dict[str, Any]], after: list[dict[str, Any]], task_id: UUID
) -> None:
    assert after[:-1] == before
    assert after[-1]["event_type"] == "memory.task.updated"
    assert after[-1]["payload"]["task_id"] == str(task_id)


def _finished(task: MemoryTask, at: datetime) -> MemoryTask:
    return replace(
        task,
        status=TaskStatus.SUCCEEDED,
        result_ref=f"ars://memory/export/{task.task_id}",
        finished_at=at,
        updated_at=at,
        lease_owner=None,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
    )


async def _connect(postgres: MemoryPostgres, user: str = "ars_admin") -> Any:
    url = f"postgresql://{user}:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{DATABASE}"
    return await asyncpg.connect(url)


def _run_migrator(postgres: MemoryPostgres, *, user: str = "memory_migrator") -> int:
    url = f"postgresql://{user}:{LOCAL_PASSWORD}@127.0.0.1:{postgres.port}/{DATABASE}"
    arguments = ["--domain=memory", "--phase=expand", "--revision=2"]
    arguments += [f"--directory={MIGRATION.parent}", f"--database-url={url}"]
    sys.path.insert(0, str(MIGRATION.parents[2]))
    return import_module("migrations._runner.runner").main(arguments)


async def _insert_legacy_task(connection: Any, task_id: UUID, task: dict[str, Any]) -> None:
    digest = "sha256:" + "a" * 64
    leased = int(task.get("lease_owner") is not None)
    ids = [CALLER_A.tenant_id, CALLER_A.caller_id, SPACE, task_id, task["status"], digest]
    leases = [leased, task["deadline_at"], task.get("lease_owner"), leased]
    times = [task.get("acquired_at"), task.get("lease_expires_at"), task.get("heartbeat_at")]
    await connection.execute(
        "INSERT INTO memory.memory_tasks (tenant_id, caller_id, space_id, task_id, kind, "
        "operation, status, request_hash, owner_digest, authz_context_hash, attempt, "
        "deadline_at, lease_owner, lease_epoch, fencing_epoch, acquired_at, lease_expires_at, "
        "heartbeat_at, started_at, finished_at, external_cleanup, result_ref, error_code, "
        "max_items, created_at, updated_at) VALUES ($1,$2,$3,$4,'export','export',$5,$6,$6,$6,"
        "$7,$8,$9,$10,$10,$11,$12,$13,$11,NULL,'not_required',NULL,NULL,10,$14,$14)",
        *ids,
        *leases,
        *times,
        task["created_at"],
    )


@pytest.mark.parametrize("lease_seconds", INVALID_LEASE_SECONDS)
async def test_application_rejects_invalid_lease_seconds_without_mutation_or_extension(
    stack: MemoryStack, lease_seconds: Any
) -> None:
    task = await _queued_task(stack)
    events_before = await read_events(db(stack))
    uow = _uow(stack)
    with pytest.raises(ValueError, match="lease_seconds"):
        await _claim(uow, task.task_id, lease_seconds=lease_seconds)
    with pytest.raises(ValueError, match="lease_seconds"):
        await _run_once(stack, task.task_id, lease_seconds=lease_seconds)
    unchanged = await _get_task(uow, task.task_id)
    assert unchanged is not None
    assert (unchanged.status, unchanged.attempt, unchanged.lease_owner) == (
        TaskStatus.QUEUED,
        0,
        None,
    )
    assert await read_events(db(stack)) == events_before
    claimed = await _claim(uow, task.task_id)
    assert claimed is not None
    stack.clock.advance(timedelta(seconds=1))
    with pytest.raises(ValueError, match="lease_seconds"):
        await _renew(stack, claimed, lease_seconds=lease_seconds)
    stored = await _get_task(uow, task.task_id)
    assert stored is not None
    assert stored.lease_expires_at == claimed.lease_expires_at
    assert stored.heartbeat_at == claimed.heartbeat_at
    assert stored.lease_epoch == claimed.lease_epoch
    assert stored.fencing_epoch == claimed.fencing_epoch
    assert await read_events(db(stack)) == events_before


@pytest.mark.parametrize("lease_seconds", INVALID_LEASE_SECONDS)
async def test_database_rejects_invalid_lease_seconds(
    memory_postgres: MemoryPostgres, lease_seconds: Any
) -> None:
    connection = await _connect(memory_postgres)
    try:
        deadline = NOW + timedelta(hours=1)
        assert await connection.fetchval(
            "SELECT memory.lease_deadline($1, CAST($2 AS jsonb), $3)",
            NOW,
            json.dumps(60),
            deadline,
        ) == NOW + timedelta(seconds=60)
        with pytest.raises((asyncpg.PostgresError, TypeError, ValueError)):
            await connection.fetchval(
                "SELECT memory.lease_deadline($1, CAST($2 AS jsonb), $3)",
                NOW,
                json.dumps(lease_seconds),
                deadline,
            )
    finally:
        await connection.close()


async def test_claim_clamps_expiry_and_renew_never_shortens_live_lease(
    stack: MemoryStack,
) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    before_deadline = task.deadline_at - timedelta(seconds=1)
    claimed = await _claim(uow, task.task_id, now=before_deadline, lease_seconds=60)
    assert claimed is not None
    assert claimed.acquired_at == before_deadline
    assert claimed.lease_expires_at == task.deadline_at
    assert claimed.acquired_at is not None and claimed.lease_expires_at is not None
    assert claimed.acquired_at < claimed.lease_expires_at <= task.deadline_at
    stack.clock.current = before_deadline + timedelta(milliseconds=250)
    renewed = await _renew(stack, claimed, lease_seconds=30)
    assert renewed.lease_expires_at == task.deadline_at
    assert renewed.heartbeat_at == before_deadline + timedelta(milliseconds=250)
    assert renewed.acquired_at == claimed.acquired_at
    assert renewed.lease_epoch == claimed.lease_epoch
    assert renewed.fencing_epoch == claimed.fencing_epoch
    assert renewed.attempt == claimed.attempt
    stack.clock.advance(timedelta(milliseconds=250))
    shorter = await _renew(stack, renewed, lease_seconds=1)
    assert shorter.lease_expires_at == renewed.lease_expires_at
    assert shorter.heartbeat_at == before_deadline + timedelta(milliseconds=500)


async def test_expired_unstarted_tasks_fail_close_once_and_remain_readable(
    stack: MemoryStack,
) -> None:
    principal = await caller_only_principal()
    task = await _queued_task(stack)
    events_before = await read_events(db(stack))
    stack.clock.current = task.deadline_at
    assert await _run_once(stack, task.task_id) is None
    stored = await _get_task(_uow(stack), task.task_id)
    _assert_failed(stored)
    assert stored is not None and stored.started_at is None
    view = await stack.services.consolidation.task(principal, task.task_id)
    assert view is not None and view["status"] == "failed"
    assert "started_at" not in view
    events_after = await read_events(db(stack))
    _assert_one_task_event(events_before, events_after, task.task_id)
    assert events_after[-1]["payload"]["status"] == "failed"
    await stack.services.spaces.create(
        principal, space_id="space-forget", retention_days=None, idempotency_key="space-2"
    )
    accepted = await stack.services.consolidation.forget(
        principal,
        space_id="space-forget",
        reason="first",
        idempotency_key="forget-1",
    )
    stack.clock.current = accepted.task.deadline_at
    assert await _run_once(stack, accepted.task.task_id) is None
    retried = await stack.services.consolidation.forget(
        principal,
        space_id="space-forget",
        reason="retry",
        idempotency_key="forget-2",
    )
    assert retried.task.task_id == accepted.task.task_id
    assert retried.task.status is TaskStatus.FAILED
    assert retried.task.started_at is None
    view = await stack.services.consolidation.task(principal, accepted.task.task_id)
    assert view is not None and view["status"] == "failed" and "started_at" not in view


@pytest.mark.parametrize("action", ["renew", "finish", "finish-expired-lease"])
async def test_expired_runtime_action_fail_closes_once(stack: MemoryStack, action: str) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    early = action == "finish-expired-lease"
    now = NOW if early else task.deadline_at - timedelta(seconds=10)
    claimed = await _claim(uow, task.task_id, now=now, lease_seconds=60)
    assert claimed is not None
    expires = claimed.lease_expires_at
    assert expires is not None
    at = expires + timedelta(seconds=1) if early else task.deadline_at
    stack.clock.current = at
    events_before = await read_events(db(stack))
    with pytest.raises(StaleLease):
        if action == "renew":
            await _renew(stack, claimed)
        else:
            outcome = _Outcome(
                TaskStatus.FAILED, claimed.external_cleanup, error_code="export_failed"
            )
            await stack.services.consolidation._runner._finish(
                CALLER_A, _finished(claimed, at), "worker-1", outcome
            )
    stored = await _get_task(uow, task.task_id)
    events_after = await read_events(db(stack))
    if early:
        assert stored is not None and stored.status is TaskStatus.RUNNING
        assert events_after == events_before
        return
    _assert_failed(stored)
    _assert_one_task_event(events_before, events_after, task.task_id)


async def test_two_transactions_allow_only_later_claim_and_reject_old_owner(
    stack: MemoryStack,
) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    first_claimed = asyncio.Event()
    release_first = asyncio.Event()
    later = NOW + timedelta(seconds=LEASE_SECONDS + 1)

    async def hold_first_claim() -> MemoryTask:
        async with uow(CALLER_A) as tx:
            claimed = await tx.tasks.claim(
                CALLER_A,
                task.task_id,
                owner="worker-1",
                now=NOW,
                lease_seconds=LEASE_SECONDS,
            )
            assert claimed is not None
            first_claimed.set()
            await release_first.wait()
            return claimed

    first_task = asyncio.create_task(hold_first_claim())
    await first_claimed.wait()
    second_task = asyncio.create_task(_claim(uow, task.task_id, owner="worker-2", now=later))
    waited_for_lock = await _wait_for_task_lock(db(stack).admin_engine)
    release_first.set()
    first = await first_task
    second = await second_task
    assert waited_for_lock
    assert second is not None
    assert second.lease_owner == "worker-2"
    assert second.attempt == first.attempt + 1
    assert second.lease_epoch == first.lease_epoch + 1
    assert second.fencing_epoch == first.fencing_epoch + 1

    stack.clock.current = later + timedelta(seconds=1)
    with pytest.raises(StaleLease):
        await _renew(stack, first, lease_seconds=LEASE_SECONDS)
    async with uow(CALLER_A) as tx:
        with pytest.raises(StaleLease):
            await tx.tasks.finish(
                CALLER_A,
                _finished(first, later + timedelta(seconds=1)),
                owner="worker-1",
            )


async def _wait_for_task_lock(engine: AsyncEngine) -> bool:
    for _ in range(100):
        async with engine.connect() as connection:
            waiting = await connection.scalar(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname=current_database() AND state='active' "
                    "AND wait_event_type='Lock' AND query ILIKE '%UPDATE memory.memory_tasks%'"
                )
            )
        if waiting:
            return True
        await asyncio.sleep(0.01)
    return False


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"lease_expires_at": NOW}, "lease_expires_at"),
        ({"lease_expires_at": NOW + timedelta(hours=2)}, "deadline"),
        (
            {
                "deadline_at": NOW + timedelta(hours=2),
                "lease_expires_at": NOW + timedelta(seconds=3601),
                "heartbeat_at": NOW,
            },
            "3600",
        ),
        (
            {"heartbeat_at": NOW + timedelta(seconds=61)},
            "heartbeat_at",
        ),
    ],
)
async def test_domain_rejects_invalid_lease_time_shape(
    stack: MemoryStack, changes: dict[str, object], message: str
) -> None:
    task = await _queued_task(stack)
    with pytest.raises(ValueError, match=message):
        replace(task, **(RUNNING | changes))


async def test_expand_migration_uses_real_runner_and_migrator_under_force_rls(
    memory_postgres: MemoryPostgres,
) -> None:
    connection = await _connect(memory_postgres)
    expired_queued = uuid4()
    expired_running = uuid4()
    over_limit = uuid4()
    try:
        await connection.execute(
            "DELETE FROM memory._ars_migration_history WHERE phase='expand' AND revision='2'"
        )
        await connection.execute(
            "ALTER TABLE memory.memory_tasks DROP CONSTRAINT IF EXISTS memory_tasks_lease_bounds"
        )
        database_now = await connection.fetchval("SELECT clock_timestamp()")
        await connection.execute(
            "INSERT INTO memory.memory_spaces (tenant_id, caller_id, space_id, status, "
            "revision, created_at, updated_at) VALUES ($1,$2,$3,'active',1,$4,$4)",
            CALLER_A.tenant_id,
            CALLER_A.caller_id,
            SPACE,
            database_now,
        )
        await _insert_legacy_task(
            connection,
            over_limit,
            {
                "status": "running",
                "deadline_at": database_now + timedelta(hours=3),
                "created_at": database_now,
                "lease_owner": "legacy-worker",
                "acquired_at": database_now,
                "lease_expires_at": database_now + timedelta(hours=2),
                "heartbeat_at": database_now + timedelta(seconds=30),
            },
        )
        await _insert_legacy_task(
            connection,
            expired_queued,
            {
                "status": "queued",
                "deadline_at": database_now - timedelta(hours=1),
                "created_at": database_now - timedelta(hours=2),
            },
        )
        await _insert_legacy_task(
            connection,
            expired_running,
            {
                "status": "running",
                "deadline_at": database_now - timedelta(minutes=1),
                "created_at": database_now - timedelta(hours=2),
                "lease_owner": "expired-worker",
                "acquired_at": database_now - timedelta(minutes=2),
                "lease_expires_at": database_now - timedelta(seconds=30),
                "heartbeat_at": database_now - timedelta(minutes=2),
            },
        )
        assert _run_migrator(memory_postgres) == 0
        summary = await connection.fetchrow(
            "SELECT (SELECT status='running' AND lease_owner='legacy-worker' "
            "AND lease_expires_at=acquired_at+interval '1 hour' AND "
            "lease_expires_at<deadline_at AND heartbeat_at<=lease_expires_at "
            "FROM memory.memory_tasks WHERE task_id=$1), (SELECT status='failed' "
            "AND lease_owner IS NULL AND started_at IS NULL AND finished_at IS NOT NULL "
            "AND error_code='lease_deadline_exceeded' FROM memory.memory_tasks WHERE task_id=$2), "
            "(SELECT status='failed' AND started_at IS NOT NULL AND finished_at IS NOT NULL "
            "FROM memory.memory_tasks WHERE task_id=$3), (SELECT relforcerowsecurity "
            "FROM pg_class WHERE oid='memory.memory_tasks'::regclass)",
            over_limit,
            expired_queued,
            expired_running,
        )
        assert tuple(summary) == (True, True, True, True)
        definition = await connection.fetchval(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid='memory.memory_tasks'::regclass AND conname='memory_tasks_lease_bounds'"
        )
        for column in ("acquired_at", "lease_expires_at", "heartbeat_at"):
            assert f"{column} IS NOT NULL" in definition
        migrator = await _connect(memory_postgres, "memory_migrator")
        try:
            assert await migrator.fetchval("SELECT count(*) FROM memory.memory_tasks") == 0
        finally:
            await migrator.close()
        uow = PostgresMemoryUnitOfWork(memory_postgres.app_factory)
        async with uow(CALLER_A) as tx:
            failed_task = await tx.tasks.get(CALLER_A, expired_queued)
        assert failed_task is not None
        assert failed_task.status is TaskStatus.FAILED
        assert failed_task.started_at is None
        async with uow(CALLER_A) as tx:
            running_task = await tx.tasks.get(CALLER_A, over_limit)
        assert running_task is not None and running_task.lease_expires_at is not None
        assert running_task.acquired_at is not None
        renew_at = running_task.lease_expires_at - timedelta(seconds=1)
        async with uow(CALLER_A) as tx:
            renewed = await PostgresTaskRepository(tx.session).renew(
                CALLER_A, running_task, owner="legacy-worker", now=renew_at, lease_seconds=60
            )
        assert renewed.lease_expires_at == running_task.acquired_at + timedelta(hours=1)
    finally:
        await connection.execute("TRUNCATE memory.memory_spaces CASCADE")
        assert _run_migrator(memory_postgres, user="ars_admin") == 0
        await connection.close()
