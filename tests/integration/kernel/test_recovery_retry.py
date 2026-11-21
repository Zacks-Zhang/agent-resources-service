from __future__ import annotations

import asyncio
from dataclasses import replace

import pytest
from integration.kernel.kernel_steps import task_command
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.tasks import (
    AttemptState,
    Resolution,
    StaleLeaseError,
    TaskOutcome,
    TaskRepository,
    TaskStatus,
)

DIGEST = "a" * 64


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
