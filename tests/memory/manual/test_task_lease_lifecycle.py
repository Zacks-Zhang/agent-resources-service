"""S01：memory task lease 校验、deadline 截断、renew 与真实 PostgreSQL fencing。"""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import datetime, timedelta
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
from ars.domains.memory.domain import TaskKind, TaskStatus
from ars.domains.memory.domain.errors import StaleLease
from ars.domains.memory.domain.tasks import MemoryTask
from ars.domains.memory.infrastructure import PostgresMemoryUnitOfWork

pytestmark = pytest.mark.asyncio
pytest_plugins = ["memory.manual.support"]

SPACE = "space-1"
LEASE_SECONDS = 10
MIGRATION = Path(__file__).resolve().parents[3] / (
    "migrations/memory/0002_task_lease_lifecycle.expand.sql"
)
INVALID_LEASE_SECONDS = (True, False, 0, -1, 3601, 1.5, "60", None)


async def _queued_task(stack: MemoryStack) -> MemoryTask:
    principal = await caller_only_principal()
    await stack.services.spaces.create(
        principal, space_id=SPACE, retention_days=None, idempotency_key="space-1"
    )
    accepted = await stack.services.consolidation.export(
        principal, space_id=SPACE, max_items=10, idempotency_key="export-1"
    )
    assert accepted.task.kind is TaskKind.EXPORT
    assert accepted.task.status is TaskStatus.QUEUED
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


async def _claimed(uow: PostgresMemoryUnitOfWork, task_id: UUID, **changes: Any) -> MemoryTask:
    task = await _claim(uow, task_id, **changes)
    assert task is not None
    return task


async def _get_task(uow: PostgresMemoryUnitOfWork, task_id: UUID) -> MemoryTask | None:
    async with uow(CALLER_A) as tx:
        return await tx.tasks.get(CALLER_A, task_id)


def _assert_failed(task: MemoryTask | None) -> None:
    assert task is not None
    assert task.status is TaskStatus.FAILED
    assert task.error_code == "lease_deadline_exceeded"
    assert task.lease_owner is None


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


def _running(task: MemoryTask, **changes: Any) -> MemoryTask:
    values: dict[str, Any] = {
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
    values.update(changes)
    return replace(task, **values)


async def _admin_connection(postgres: MemoryPostgres) -> Any:
    return await asyncpg.connect(
        user="ars_admin",
        password=LOCAL_PASSWORD,
        database=DATABASE,
        host="127.0.0.1",
        port=postgres.port,
    )


async def _insert_legacy_task(connection: Any, task_id: UUID, task: dict[str, object]) -> None:
    digest = "sha256:" + "a" * 64
    leased = task.get("lease_owner") is not None
    await connection.execute(
        "INSERT INTO memory.memory_tasks ("
        "tenant_id, caller_id, space_id, task_id, kind, operation, status, request_hash, "
        "owner_digest, authz_context_hash, attempt, deadline_at, lease_owner, lease_epoch, "
        "fencing_epoch, acquired_at, lease_expires_at, heartbeat_at, started_at, finished_at, "
        "external_cleanup, result_ref, error_code, max_items, created_at, updated_at) "
        "VALUES ($1,$2,$3,$4,'export','export',$5,$6,$6,$6,$7,$8,$9,$10,$10,$11,$12,$13,$11,"
        "NULL,'not_required',NULL,NULL,10,$14,$14)",
        CALLER_A.tenant_id,
        CALLER_A.caller_id,
        SPACE,
        task_id,
        task["status"],
        digest,
        int(leased),
        task["deadline_at"],
        task.get("lease_owner"),
        int(leased),
        task.get("acquired_at"),
        task.get("lease_expires_at"),
        task.get("heartbeat_at"),
        task["created_at"],
    )


@pytest.mark.parametrize("lease_seconds", INVALID_LEASE_SECONDS)
async def test_application_rejects_invalid_lease_seconds_without_mutation(
    stack: MemoryStack, lease_seconds: Any
) -> None:
    task = await _queued_task(stack)
    events_before = await read_events(db(stack))
    uow = _uow(stack)
    with pytest.raises(ValueError, match="lease_seconds"):
        await _claim(uow, task.task_id, lease_seconds=lease_seconds)
    with pytest.raises(ValueError, match="lease_seconds"):
        await stack.services.consolidation.run_once(
            CALLER_A,
            task.task_id,
            owner="worker-1",
            lease_seconds=lease_seconds,
        )
    unchanged = await _get_task(uow, task.task_id)
    assert unchanged is not None
    assert (unchanged.status, unchanged.attempt, unchanged.lease_owner) == (
        TaskStatus.QUEUED,
        0,
        None,
    )
    assert await read_events(db(stack)) == events_before


@pytest.mark.parametrize("lease_seconds", INVALID_LEASE_SECONDS)
async def test_renew_rejects_invalid_lease_seconds_without_extension(
    stack: MemoryStack, lease_seconds: Any
) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    claimed = await _claimed(uow, task.task_id)
    stack.clock.advance(timedelta(seconds=1))
    with pytest.raises(ValueError, match="lease_seconds"):
        await stack.services.consolidation.renew(
            CALLER_A,
            claimed,
            owner="worker-1",
            lease_seconds=lease_seconds,
        )
    stored = await _get_task(uow, task.task_id)
    assert stored is not None
    assert stored.lease_expires_at == claimed.lease_expires_at
    assert stored.heartbeat_at == claimed.heartbeat_at
    assert stored.lease_epoch == claimed.lease_epoch
    assert stored.fencing_epoch == claimed.fencing_epoch


@pytest.mark.parametrize("lease_seconds", INVALID_LEASE_SECONDS)
async def test_database_rejects_invalid_lease_seconds(
    memory_postgres: MemoryPostgres, lease_seconds: Any
) -> None:
    connection = await _admin_connection(memory_postgres)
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


async def test_claim_clamps_expiry_to_deadline_and_rejects_expired_task(
    stack: MemoryStack,
) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    before_deadline = task.deadline_at - timedelta(seconds=1)
    claimed = await _claimed(uow, task.task_id, now=before_deadline, lease_seconds=60)
    assert claimed.acquired_at == before_deadline
    assert claimed.lease_expires_at == task.deadline_at
    acquired_at = claimed.acquired_at
    lease_expires_at = claimed.lease_expires_at
    assert acquired_at is not None
    assert lease_expires_at is not None
    assert acquired_at < lease_expires_at <= task.deadline_at
    assert (
        await _claim(uow, task.task_id, owner="worker-2", now=task.deadline_at, lease_seconds=60)
        is None
    )
    expired = await _get_task(uow, task.task_id)
    _assert_failed(expired)


async def test_renew_extends_live_lease_without_changing_epochs(stack: MemoryStack) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    claimed = await _claimed(uow, task.task_id)
    stack.clock.advance(timedelta(seconds=5))
    renewed = await stack.services.consolidation.renew(
        CALLER_A, claimed, owner="worker-1", lease_seconds=30
    )
    assert renewed.lease_expires_at == NOW + timedelta(seconds=35)
    assert renewed.heartbeat_at == NOW + timedelta(seconds=5)
    assert renewed.acquired_at == claimed.acquired_at
    assert renewed.lease_epoch == claimed.lease_epoch
    assert renewed.fencing_epoch == claimed.fencing_epoch
    assert renewed.attempt == claimed.attempt
    stack.clock.advance(timedelta(seconds=1))
    shorter = await stack.services.consolidation.renew(
        CALLER_A, renewed, owner="worker-1", lease_seconds=1
    )
    assert shorter.lease_expires_at == renewed.lease_expires_at
    assert shorter.heartbeat_at == NOW + timedelta(seconds=6)


async def test_expired_lease_cannot_finish_even_without_new_owner(stack: MemoryStack) -> None:
    task = await _queued_task(stack)
    events_before = await read_events(db(stack))
    uow = _uow(stack)
    claimed = await _claimed(uow, task.task_id)
    claimed_expires_at = claimed.lease_expires_at
    assert claimed_expires_at is not None
    async with uow(CALLER_A) as tx:
        with pytest.raises(StaleLease):
            await tx.tasks.finish(
                CALLER_A,
                _finished(claimed, claimed_expires_at + timedelta(seconds=1)),
                owner="worker-1",
            )
    stored = await _get_task(uow, task.task_id)
    assert stored is not None
    assert stored.status is TaskStatus.RUNNING
    assert stored.lease_owner == "worker-1"
    assert await read_events(db(stack)) == events_before


async def test_expired_renew_is_rejected_and_fail_closes_task(stack: MemoryStack) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    claimed = await _claimed(
        uow, task.task_id, now=task.deadline_at - timedelta(seconds=10), lease_seconds=60
    )
    stack.clock.current = task.deadline_at
    with pytest.raises(StaleLease):
        await stack.services.consolidation.renew(
            CALLER_A, claimed, owner="worker-1", lease_seconds=60
        )
    _assert_failed(await _get_task(uow, task.task_id))


async def test_expired_finish_is_rejected_and_fail_closes_task(stack: MemoryStack) -> None:
    task = await _queued_task(stack)
    uow = _uow(stack)
    claimed = await _claimed(
        uow, task.task_id, now=task.deadline_at - timedelta(seconds=10), lease_seconds=60
    )
    stack.clock.current = task.deadline_at
    outcome = _Outcome(TaskStatus.FAILED, claimed.external_cleanup, error_code="export_failed")
    with pytest.raises(StaleLease):
        await stack.services.consolidation._runner._finish(CALLER_A, claimed, "worker-1", outcome)
    _assert_failed(await _get_task(uow, task.task_id))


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

    async with uow(CALLER_A) as tx:
        with pytest.raises(StaleLease):
            await tx.tasks.renew(
                CALLER_A,
                first,
                owner="worker-1",
                now=later + timedelta(seconds=1),
                lease_seconds=LEASE_SECONDS,
            )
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
        _running(task, **changes)


async def test_expand_migration_tightens_existing_over_deadline_lease(
    clean_memory: None, memory_postgres: MemoryPostgres
) -> None:
    connection = await _admin_connection(memory_postgres)
    transaction = connection.transaction()
    await transaction.start()
    try:
        await connection.execute(
            "ALTER TABLE memory.memory_tasks DROP CONSTRAINT IF EXISTS memory_tasks_lease_bounds"
        )
        database_now = await connection.fetchval("SELECT clock_timestamp()")
        task_id = uuid4()
        expired_task_id = uuid4()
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
            task_id,
            {
                "status": "running",
                "deadline_at": database_now + timedelta(hours=1),
                "created_at": database_now,
                "lease_owner": "legacy-worker",
                "acquired_at": database_now,
                "lease_expires_at": database_now + timedelta(hours=2),
                "heartbeat_at": database_now + timedelta(seconds=30),
            },
        )
        await _insert_legacy_task(
            connection,
            expired_task_id,
            {
                "status": "queued",
                "deadline_at": database_now - timedelta(hours=1),
                "created_at": database_now - timedelta(hours=2),
            },
        )
        await connection.execute(MIGRATION.read_text(encoding="utf-8"))
        stored = await connection.fetchrow(
            "SELECT status,lease_owner,acquired_at,lease_expires_at,deadline_at,heartbeat_at "
            "FROM memory.memory_tasks WHERE task_id=$1",
            task_id,
        )
        assert stored is not None
        assert stored["status"] == "running"
        assert stored["lease_owner"] == "legacy-worker"
        assert stored["acquired_at"] < stored["lease_expires_at"]
        assert stored["lease_expires_at"] == stored["deadline_at"]
        assert stored["heartbeat_at"] <= stored["lease_expires_at"]
        expired = await connection.fetchrow(
            "SELECT status,lease_owner,finished_at,error_code FROM memory.memory_tasks "
            "WHERE task_id=$1",
            expired_task_id,
        )
        assert expired is not None
        assert expired["status"] == "failed"
        assert expired["lease_owner"] is None
        assert expired["finished_at"] is not None
        assert expired["error_code"] == "lease_deadline_exceeded"
    finally:
        await transaction.rollback()
        await connection.close()
