from __future__ import annotations

import asyncio
from dataclasses import replace

import pytest
from integration.kernel.kernel_steps import OTHER_DIGEST, task_command
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.kernel.tasks import CreateTask, IdempotencyConflictError, Task, TaskKey, TaskRepository


async def _begin(session: AsyncSession, scope: CallerScope) -> None:
    await session.begin()
    await session.execute(
        text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
        {"tenant_id": scope.tenant_id},
    )
    await session.execute(
        text("SELECT set_config('app.caller_id', :caller_id, true)"),
        {"caller_id": scope.caller_id},
    )


async def _create_race(
    factory: async_sessionmaker[AsyncSession],
    scope: CallerScope,
    winner_command: CreateTask,
    loser_command: CreateTask,
) -> tuple[Task, Task | Exception]:
    left = factory()
    right = factory()
    try:
        await asyncio.gather(_begin(left, scope), _begin(right, scope))
        winner_task = await TaskRepository(left).create(winner_command)
        pending = asyncio.create_task(TaskRepository(right).create(loser_command))
        await asyncio.sleep(0)
        assert not pending.done(), "the loser must wait on the uncommitted task primary key"
        await left.commit()
        try:
            loser_task: Task | Exception = await asyncio.wait_for(pending, timeout=5)
        except Exception as exc:
            loser_task = exc
        return winner_task, loser_task
    finally:
        await asyncio.gather(left.rollback(), right.rollback())
        await asyncio.gather(left.close(), right.close())


async def _assert_only_winner(
    factory: async_sessionmaker[AsyncSession], scope: CallerScope, command: CreateTask
) -> None:
    key = TaskKey(command.tenant_id, command.caller_id, command.task_id)
    async with caller_transaction(factory, scope) as session:
        persisted = await TaskRepository(session).get(key)
        assert persisted is not None
        assert persisted.request_hash == command.request_hash
        assert persisted.idempotency_key == command.idempotency_key
        tasks = await session.execute(text("SELECT count(*) FROM kernel_tasks.tasks"))
        idempotency = await session.execute(
            text("SELECT count(*) FROM kernel_tasks.task_idempotency")
        )
        assert tasks.scalar_one() == 1
        assert idempotency.scalar_one() == 1


@pytest.mark.asyncio
async def test_same_task_id_and_idempotency_scope_returns_winner_under_race(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    command = task_command(caller_scope)

    winner, loser = await _create_race(session_factory, caller_scope, command, command)

    assert winner.task_id == command.task_id
    assert isinstance(loser, Task)
    assert loser.task_id == command.task_id
    assert winner.revision == loser.revision == 1
    await _assert_only_winner(session_factory, caller_scope, command)


@pytest.mark.asyncio
async def test_same_task_id_and_scope_with_different_hash_preserves_winner(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    command = task_command(caller_scope)

    winner, loser = await _create_race(
        session_factory, caller_scope, command, replace(command, request_hash=OTHER_DIGEST)
    )

    assert winner.request_hash == command.request_hash
    assert isinstance(loser, IdempotencyConflictError)
    await _assert_only_winner(session_factory, caller_scope, command)


@pytest.mark.asyncio
async def test_different_idempotency_scope_cannot_reuse_task_id(
    session_factory: async_sessionmaker[AsyncSession], caller_scope: CallerScope
) -> None:
    command = task_command(caller_scope)

    winner, loser = await _create_race(
        session_factory,
        caller_scope,
        command,
        replace(command, idempotency_key="different-scope"),
    )

    assert winner.task_id == command.task_id
    assert isinstance(loser, IdempotencyConflictError)
    await _assert_only_winner(session_factory, caller_scope, command)
