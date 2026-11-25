from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from uuid import UUID

from integration.kernel.kernel_steps import projection_for
from integration.kernel.runtime import CallerScope, caller_transaction
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.events import ConsumerRepository
from ars.kernel.tasks import TaskKey, TaskRepository


@asynccontextmanager
async def _sessions(url: str) -> AsyncGenerator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(url, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


def _key(scope: CallerScope, task_id: str) -> TaskKey:
    return TaskKey(scope.tenant_id, scope.caller_id, UUID(task_id))


def acquire_worker(url: str, scope: CallerScope, task_id: str, owner: str, result_queue) -> None:
    async def run() -> None:
        async with _sessions(url) as factory, caller_transaction(factory, scope) as session:
            task = await TaskRepository(session).acquire(_key(scope, task_id), owner, 30)
            if task is None:
                result_queue.put({"acquired": False})
            else:
                result_queue.put(
                    {
                        "acquired": True,
                        "owner": owner,
                        "attempt": task.attempt,
                        "lease_epoch": task.lease_epoch,
                        "fencing_epoch": task.fencing_epoch,
                    }
                )

    asyncio.run(run())


def authorized_send_worker(
    url: str,
    key: TaskKey,
    result_queue,
    sink,
) -> None:
    async def run() -> None:
        scope = CallerScope(key.tenant_id, key.caller_id)
        async with _sessions(url) as factory, caller_transaction(factory, scope) as session:
            repository = TaskRepository(session)
            task = await repository.acquire(key, "worker-authorized", 1)
            assert task is not None
            lease = task.current_lease()
            await repository.prepare_attempt(lease)
            await repository.authorize_send(lease)
        result_queue.put("authorized")
        with sink.get_lock():
            sink.value += 1
        result_queue.put("sent")
        await asyncio.sleep(30)

    asyncio.run(run())


def prepared_worker(url: str, scope: CallerScope, task_id: str, result_queue) -> None:
    async def run() -> None:
        async with _sessions(url) as factory, caller_transaction(factory, scope) as session:
            repository = TaskRepository(session)
            task = await repository.acquire(_key(scope, task_id), "worker-prepared", 1)
            assert task is not None
            await repository.prepare_attempt(task.current_lease())
        result_queue.put("prepared")
        await asyncio.sleep(30)

    asyncio.run(run())


def uncommitted_consumer_worker(
    url: str, scope: CallerScope, event, consumer: str, result_queue
) -> None:
    async def run() -> None:
        async def apply(session, current_event) -> None:
            await projection_for(consumer)(session, current_event)
            result_queue.put("projection-written")
            await asyncio.sleep(30)

        async with _sessions(url) as factory, caller_transaction(factory, scope) as session:
            await ConsumerRepository(session, consumer).deliver(event, apply)

    asyncio.run(run())
