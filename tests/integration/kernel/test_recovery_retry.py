from __future__ import annotations

import asyncio
from dataclasses import replace

import pytest
from integration.kernel.kernel_steps import task_command
from integration.kernel.runtime import CallerScope, KernelPostgres, caller_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.tasks import (
    AttemptState,
    InvalidAttemptStateError,
    Resolution,
    StaleLeaseError,
    TaskOutcome,
    TaskRepository,
    TaskStatus,
)

DIGEST = "a" * 64
SECOND_ATTEMPT = 2
THIRD_ATTEMPT = 3


async def _acquire_after_delay(factory, scope, task, owner: str, lease_seconds: int = 1):
    await asyncio.sleep(1.1)
    async with caller_transaction(factory, scope) as session:
        return await TaskRepository(session).acquire(task.key, owner, lease_seconds)


async def _insert_attempt(postgres: KernelPostgres, task, state: AttemptState) -> None:
    engine = create_async_engine(postgres.administrator_url, poolclass=NullPool)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "INSERT INTO kernel_tasks.task_attempts ("
                    "tenant_id, caller_id, task_id, attempt, request_hash, "
                    "provider_idempotency_key, state, lease_owner, lease_epoch, "
                    "fencing_epoch, authorized_at, completed_at, recovered_at"
                    ") VALUES ("
                    ":tenant_id, :caller_id, :task_id, :attempt, :request_hash, "
                    ":provider_key, :state, :owner, :lease_epoch, :fencing_epoch, "
                    "CASE WHEN :state = 'OUTCOME_UNKNOWN' THEN clock_timestamp() ELSE NULL END, "
                    "CASE WHEN :state = 'OUTCOME_UNKNOWN' THEN clock_timestamp() ELSE NULL END, "
                    "CASE WHEN :state = 'OUTCOME_UNKNOWN' THEN clock_timestamp() ELSE NULL END)"
                ),
                {
                    "tenant_id": task.tenant_id,
                    "caller_id": task.caller_id,
                    "task_id": task.task_id,
                    "attempt": task.attempt,
                    "request_hash": task.request_hash,
                    "provider_key": f"ars:{task.task_id}:{task.attempt}",
                    "state": state.value,
                    "owner": task.lease_owner,
                    "lease_epoch": task.lease_epoch,
                    "fencing_epoch": task.fencing_epoch,
                },
            )
    finally:
        await engine.dispose()


async def _assert_blocked_operations(
    factory, scope, lease, sink: list[int], complete_direct: bool
) -> None:
    for operation in ("prepare", "authorize", "complete"):
        async with caller_transaction(factory, scope) as session:
            repository = TaskRepository(session)
            with pytest.raises(StaleLeaseError):
                if operation == "prepare":
                    await repository.prepare_attempt(lease)
                elif operation == "authorize":
                    await repository.authorize_send(lease)
                    sink.append(lease.attempt)
                elif complete_direct:
                    await repository.complete(
                        lease,
                        TaskOutcome(TaskStatus.SUCCEEDED, "result://blocked", DIGEST),
                    )
                else:
                    await repository.complete_attempt(
                        lease,
                        TaskOutcome(TaskStatus.SUCCEEDED, "result://blocked", DIGEST),
                    )


@pytest.mark.asyncio
async def test_unknown_recovery_retry_is_stable_and_can_be_resolved(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        first_lease = acquired.current_lease()
        await repository.prepare_attempt(first_lease)
        await repository.authorize_send(first_lease)

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        successor_task = await repository.acquire(task.key, "worker-b", 30)
        assert successor_task is not None
        successor = successor_task.current_lease()
        recovered = await repository.recover_attempt(successor)
        assert recovered is not None and recovered.state is AttemptState.OUTCOME_UNKNOWN
        unknown = await repository.get(task.key)
        assert unknown is not None and unknown.status is TaskStatus.OUTCOME_UNKNOWN
        recovered_revision = unknown.revision

    with pytest.raises(StaleLeaseError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).recover_attempt(replace(successor, owner="worker-c"))

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        repeated = await repository.recover_attempt(successor)
        assert repeated == recovered
        current = await repository.get(task.key)
        assert current is not None and current.revision == recovered_revision
        resolved = await repository.resolve_unknown(
            task.key, Resolution(TaskStatus.SUCCEEDED, DIGEST, "provider-request-1")
        )
        assert resolved is not None
        assert resolved.resolution_outcome is TaskStatus.SUCCEEDED
        assert resolved.revision == recovered_revision + 1


@pytest.mark.asyncio
async def test_prepared_recovery_retry_is_stable_and_requires_valid_lease(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        await repository.prepare_attempt(acquired.current_lease())

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        successor_task = await repository.acquire(task.key, "worker-b", 1)
        assert successor_task is not None
        successor = successor_task.current_lease()
        recovered = await repository.recover_attempt(successor)
        assert recovered is not None and recovered.state is AttemptState.CANCELLED
        current = await repository.get(task.key)
        assert current is not None
        recovered_revision = current.revision

        repeated = await repository.recover_attempt(successor)
        assert repeated == recovered
        current = await repository.get(task.key)
        assert current is not None and current.revision == recovered_revision

    with pytest.raises(StaleLeaseError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).recover_attempt(replace(successor, owner="worker-c"))

    await asyncio.sleep(1.1)
    with pytest.raises(StaleLeaseError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).recover_attempt(successor)

    async with caller_transaction(session_factory, caller_scope) as session:
        current = await TaskRepository(session).get(task.key)
        assert current is not None and current.revision == recovered_revision


@pytest.mark.asyncio
async def test_cancelled_recovery_retry_rejects_changed_task_state(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        await repository.prepare_attempt(acquired.current_lease())

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        successor_task = await repository.acquire(task.key, "worker-b", 30)
        assert successor_task is not None
        successor = successor_task.current_lease()
        recovered = await repository.recover_attempt(successor)
        assert recovered is not None and recovered.state is AttemptState.CANCELLED
        completed = await repository.complete(
            successor,
            TaskOutcome(TaskStatus.SUCCEEDED, "result://task/recovered", DIGEST),
        )
        assert completed.status is TaskStatus.SUCCEEDED

    with pytest.raises(StaleLeaseError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).recover_attempt(successor)

    async with caller_transaction(session_factory, caller_scope) as session:
        current = await TaskRepository(session).get(task.key)
        assert current is not None and current.revision == completed.revision


@pytest.mark.parametrize(
    "resolution_outcome",
    [TaskStatus.SUCCEEDED, TaskStatus.FAILED, TaskStatus.CANCELLED],
)
@pytest.mark.asyncio
async def test_recovery_spans_empty_acquires_and_every_resolution_is_terminal(
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    resolution_outcome: TaskStatus,
) -> None:
    sink: list[int] = []
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        await repository.authorize_send(lease)
    sink.append(lease.attempt)

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-b")
    assert acquired is not None and acquired.attempt == SECOND_ATTEMPT

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-c")
    assert acquired is not None
    successor = acquired.current_lease()
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        recovered = await repository.recover_attempt(successor)
        assert recovered is not None
        assert recovered.attempt == 1
        assert recovered.state is AttemptState.OUTCOME_UNKNOWN

    await _assert_blocked_operations(
        session_factory, caller_scope, successor, sink, complete_direct=False
    )
    assert sink == [1]

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        resolved = await repository.resolve_unknown(
            task.key,
            Resolution(resolution_outcome, DIGEST, f"provider-{resolution_outcome.value}"),
        )
        assert resolved is not None
        assert resolved.status is TaskStatus.OUTCOME_UNKNOWN
        assert resolved.resolution_outcome is resolution_outcome
        assert resolved.resolution_provider_request_id == f"provider-{resolution_outcome.value}"
        assert resolved.resolved_at is not None

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        repeated = await repository.recover_attempt(successor)
        assert repeated == recovered
        current = await repository.get(task.key)
        assert current == resolved

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        assert await TaskRepository(session).acquire(task.key, "worker-d", 30) is None

    await _assert_blocked_operations(
        session_factory, caller_scope, successor, sink, complete_direct=True
    )

    async with caller_transaction(session_factory, caller_scope) as session:
        current = await TaskRepository(session).get(task.key)
        attempts = await session.execute(
            text("SELECT attempt, state FROM kernel_tasks.task_attempts ORDER BY attempt")
        )
        assert current == resolved
        assert attempts.all() == [(1, "OUTCOME_UNKNOWN")]
    assert sink == [1]


@pytest.mark.asyncio
async def test_unknown_recovery_cannot_recover_or_bulk_resolve_another_attempt(
    kernel_postgres: KernelPostgres,
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
) -> None:
    sink: list[int] = []
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        await repository.authorize_send(lease)
    sink.append(lease.attempt)

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-b")
    assert acquired is not None and acquired.attempt == SECOND_ATTEMPT
    await _insert_attempt(kernel_postgres, acquired, AttemptState.PREPARED)

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-c")
    assert acquired is not None
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        successor = acquired.current_lease()
        first = await repository.recover_attempt(successor)
        assert first is not None and first.attempt == 1
        assert first.state is AttemptState.OUTCOME_UNKNOWN
        repeated = await repository.recover_attempt(successor)
        assert repeated == first
        resolved = await repository.resolve_unknown(
            task.key, Resolution(TaskStatus.SUCCEEDED, DIGEST, "provider-first")
        )
        assert resolved is not None
        pending = await session.execute(
            text(
                "SELECT attempt FROM kernel_tasks.pending_attempts("
                ":tenant_id, :caller_id, :task_id, NULL) ORDER BY attempt"
            ),
            {
                "tenant_id": task.tenant_id,
                "caller_id": task.caller_id,
                "task_id": task.task_id,
            },
        )
        assert pending.scalars().all() == [SECOND_ATTEMPT]

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        assert await repository.recover_attempt(successor) == first
        current = await repository.get(task.key)
        attempts = await session.execute(
            text("SELECT attempt, state FROM kernel_tasks.task_attempts ORDER BY attempt")
        )
        assert current == resolved
        assert attempts.all() == [
            (1, "OUTCOME_UNKNOWN"),
            (SECOND_ATTEMPT, "PREPARED"),
        ]
    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        assert await repository.acquire(task.key, "worker-d", 30) is None
        current = await repository.get(task.key)
        assert current == resolved
    assert sink == [1]


@pytest.mark.asyncio
async def test_multiple_unknown_rows_fail_closed_and_persist_original_resolution(
    kernel_postgres: KernelPostgres,
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
) -> None:
    sink: list[int] = []
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        await repository.authorize_send(lease)
    sink.append(lease.attempt)

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-b")
    assert acquired is not None
    resolution = Resolution(TaskStatus.SUCCEEDED, DIGEST, "provider-original")
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        successor = acquired.current_lease()
        recovered = await repository.recover_attempt(successor)
        assert recovered is not None and recovered.state is AttemptState.OUTCOME_UNKNOWN
        resolved = await repository.resolve_unknown(task.key, resolution)
        assert resolved is not None

    await _insert_attempt(kernel_postgres, acquired, AttemptState.OUTCOME_UNKNOWN)
    async with caller_transaction(session_factory, caller_scope) as session:
        before = await session.execute(
            text("SELECT * FROM kernel_tasks.task_attempts ORDER BY attempt")
        )
        before_rows = before.mappings().all()

    with pytest.raises(InvalidAttemptStateError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).recover_attempt(successor)
    with pytest.raises(InvalidAttemptStateError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).resolve_unknown(task.key, resolution)

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        assert await repository.acquire(task.key, "worker-c", 30) is None
        current = await repository.get(task.key)
        after = await session.execute(
            text("SELECT * FROM kernel_tasks.task_attempts ORDER BY attempt")
        )
        assert current == resolved
        assert after.mappings().all() == before_rows
    assert sink == [1]


@pytest.mark.asyncio
async def test_multiple_prepared_recoveries_are_idempotent_per_acquire(
    kernel_postgres: KernelPostgres,
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
) -> None:
    sink: list[int] = []
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        await repository.prepare_attempt(acquired.current_lease())

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-b")
    assert acquired is not None and acquired.attempt == SECOND_ATTEMPT
    await _insert_attempt(kernel_postgres, acquired, AttemptState.PREPARED)

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-c")
    assert acquired is not None
    first_lease = acquired.current_lease()
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        first = await repository.recover_attempt(first_lease)
        assert first is not None and first.attempt == 1
        assert first.state is AttemptState.CANCELLED
        current = await repository.get(task.key)
        assert current is not None
        first_revision = current.revision

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        repeated = await repository.recover_attempt(first_lease)
        current = await repository.get(task.key)
        assert repeated == first
        assert current is not None and current.revision == first_revision

    acquired = await _acquire_after_delay(session_factory, caller_scope, task, "worker-d", 30)
    assert acquired is not None
    second_lease = acquired.current_lease()
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        second = await repository.recover_attempt(second_lease)
        assert second is not None and second.attempt == SECOND_ATTEMPT
        assert second.state is AttemptState.CANCELLED
        current = await repository.get(task.key)
        assert current is not None
        second_revision = current.revision

    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        repeated = await repository.recover_attempt(second_lease)
        current = await repository.get(task.key)
        attempts = await session.execute(
            text("SELECT attempt, state FROM kernel_tasks.task_attempts ORDER BY attempt")
        )
        assert repeated == second
        assert current is not None and current.revision == second_revision
        assert attempts.all() == [
            (1, "CANCELLED"),
            (SECOND_ATTEMPT, "CANCELLED"),
        ]
    assert sink == []


async def _task_and_attempt_rows(session):
    stored = await session.execute(text("SELECT * FROM kernel_tasks.tasks"))
    attempts = await session.execute(
        text("SELECT * FROM kernel_tasks.task_attempts ORDER BY attempt")
    )
    return stored.mappings().all(), attempts.mappings().all()


@pytest.mark.parametrize("resolved_first", (False, True), ids=("initial", "idempotent-replay"))
@pytest.mark.parametrize("injected_state", (AttemptState.PREPARED, AttemptState.SEND_AUTHORIZED))
@pytest.mark.asyncio
async def test_earlier_pending_always_blocks_resolution(
    kernel_postgres: KernelPostgres,
    session_factory: async_sessionmaker[AsyncSession],
    caller_scope: CallerScope,
    resolved_first: bool,
    injected_state: AttemptState,
) -> None:
    sink: list[int] = []
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        task = await repository.create(task_command(caller_scope))
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        await repository.prepare_attempt(acquired.current_lease())

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        acquired = await repository.acquire(task.key, "worker-b", 1)
        assert acquired is not None and acquired.attempt == SECOND_ATTEMPT
        second = acquired.current_lease()
        cancelled = await repository.recover_attempt(second)
        assert cancelled is not None and cancelled.state is AttemptState.CANCELLED
        await repository.prepare_attempt(second)
        await repository.authorize_send(second)
        sink.append(second.attempt)

    await asyncio.sleep(1.1)
    resolution = Resolution(TaskStatus.SUCCEEDED, DIGEST, "provider-integrity")
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        acquired = await repository.acquire(task.key, "worker-c", 30)
        assert acquired is not None and acquired.attempt == THIRD_ATTEMPT
        unknown = await repository.recover_attempt(acquired.current_lease())
        assert unknown is not None and unknown.attempt == SECOND_ATTEMPT
        assert unknown.state is AttemptState.OUTCOME_UNKNOWN
        if resolved_first:
            persisted = await repository.resolve_unknown(task.key, resolution)
            assert persisted is not None and persisted.resolved_at is not None

    admin = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    try:
        async with admin.begin() as connection:
            result = await connection.execute(
                text(
                    "UPDATE kernel_tasks.task_attempts SET state = :state, "
                    "authorized_at = CASE WHEN :state = 'SEND_AUTHORIZED' "
                    "THEN clock_timestamp() ELSE NULL END "
                    "WHERE tenant_id = :tenant_id AND caller_id = :caller_id "
                    "AND task_id = :task_id AND attempt = 1"
                ),
                {
                    "state": injected_state.value,
                    "tenant_id": task.tenant_id,
                    "caller_id": task.caller_id,
                    "task_id": task.task_id,
                },
            )
            assert result.rowcount == 1
    finally:
        await admin.dispose()

    async with caller_transaction(session_factory, caller_scope) as session:
        before = await _task_and_attempt_rows(session)

    with pytest.raises(InvalidAttemptStateError):
        async with caller_transaction(session_factory, caller_scope) as session:
            await TaskRepository(session).resolve_unknown(task.key, resolution)

    async with caller_transaction(session_factory, caller_scope) as session:
        after = await _task_and_attempt_rows(session)
    assert before == after
    assert sink == [SECOND_ATTEMPT]
