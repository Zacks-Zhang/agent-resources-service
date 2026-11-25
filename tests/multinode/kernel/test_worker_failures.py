from __future__ import annotations

import asyncio
import multiprocessing
import signal

import pytest
from integration.kernel.kernel_steps import (
    DIGEST,
    aggregate_for,
    ensure_projection,
    event_draft,
    projection_count,
    projection_for,
    task_command,
)
from integration.kernel.runtime import caller_transaction
from multinode.kernel.worker import (
    acquire_worker,
    authorized_send_worker,
    prepared_worker,
    uncommitted_consumer_worker,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from ars.kernel.events import ConsumerRepository, DeliveryStatus, EventLogRepository
from ars.kernel.tasks import (
    AttemptState,
    InvalidAttemptStateError,
    StaleLeaseError,
    TaskAttempt,
    TaskOutcome,
    TaskRepository,
    TaskStatus,
)

SECOND_ATTEMPT = 2


def _stop_process(process) -> None:
    if process.is_alive():
        process.kill()
    process.join(timeout=15)
    assert not process.is_alive()


async def _create_task(factory, scope):
    async with caller_transaction(factory, scope) as session:
        return await TaskRepository(session).create(task_command(scope))


@pytest.mark.asyncio
async def test_eight_processes_competing_for_one_task_have_one_winner(
    kernel_postgres, session_factory, caller_scope
) -> None:
    task = await _create_task(session_factory, caller_scope)
    context = multiprocessing.get_context("spawn")
    result_queue = context.Queue()
    processes = [
        context.Process(
            target=acquire_worker,
            args=(
                kernel_postgres.application_url,
                caller_scope,
                str(task.task_id),
                f"worker-{index}",
                result_queue,
            ),
        )
        for index in range(8)
    ]
    try:
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=45)
            assert not process.is_alive()
            assert process.exitcode == 0
        results = [result_queue.get(timeout=5) for _ in processes]
    finally:
        for process in processes:
            _stop_process(process)
        result_queue.close()
        result_queue.join_thread()

    winners = [result for result in results if result["acquired"]]
    assert len(winners) == 1
    assert winners[0]["attempt"] == 1
    assert winners[0]["lease_epoch"] == 1
    assert winners[0]["fencing_epoch"] == 1
    assert sum(not result["acquired"] for result in results) == len(processes) - 1
    async with caller_transaction(session_factory, caller_scope) as session:
        stored = await TaskRepository(session).get(task.key)
        assert stored is not None
        assert stored.lease_owner == winners[0]["owner"]
        assert stored.attempt == 1


@pytest.mark.asyncio
async def test_sigkill_after_send_authorization_never_blindly_resends(
    kernel_postgres, session_factory, caller_scope
) -> None:
    task = await _create_task(session_factory, caller_scope)
    context = multiprocessing.get_context("spawn")
    result_queue = context.Queue()
    sink = context.Value("i", 0)
    process = context.Process(
        target=authorized_send_worker,
        args=(
            kernel_postgres.application_url,
            task.key,
            result_queue,
            sink,
        ),
    )
    try:
        process.start()
        assert result_queue.get(timeout=30) == "authorized"
        assert result_queue.get(timeout=10) == "sent"
        process.kill()
        process.join(timeout=15)
        assert process.exitcode == -signal.SIGKILL
        assert sink.value == 1

        await asyncio.sleep(1.1)
        async with caller_transaction(session_factory, caller_scope) as session:
            repository = TaskRepository(session)
            acquired = await repository.acquire(task.key, "worker-successor", 30)
            assert acquired is not None
            successor = acquired.current_lease()
        with pytest.raises(InvalidAttemptStateError):
            async with caller_transaction(session_factory, caller_scope) as session:
                await TaskRepository(session).complete(
                    successor,
                    TaskOutcome(
                        status=TaskStatus.SUCCEEDED,
                        result_ref="result://must-not-bypass-recovery",
                        result_digest=DIGEST,
                    ),
                )
        async with caller_transaction(session_factory, caller_scope) as session:
            repository = TaskRepository(session)
            recovered = await repository.recover_attempt(successor)
            assert recovered is not None
            assert recovered.state is AttemptState.OUTCOME_UNKNOWN
        with pytest.raises(StaleLeaseError):
            async with caller_transaction(session_factory, caller_scope) as session:
                await TaskRepository(session).authorize_send(successor)
        async with caller_transaction(session_factory, caller_scope) as session:
            stored = await TaskRepository(session).get(task.key)
            assert stored is not None
            assert stored.status is TaskStatus.OUTCOME_UNKNOWN
            attempts = await session.execute(
                text("SELECT count(*) FROM kernel_tasks.task_attempts")
            )
            assert attempts.scalar_one() == 1
        assert sink.value == 1
    finally:
        _stop_process(process)
        result_queue.close()
        result_queue.join_thread()


@pytest.mark.asyncio
async def test_sigkill_before_send_authorization_allows_safe_successor(
    kernel_postgres, session_factory, caller_scope
) -> None:
    task = await _create_task(session_factory, caller_scope)
    context = multiprocessing.get_context("spawn")
    result_queue = context.Queue()
    process = context.Process(
        target=prepared_worker,
        args=(
            kernel_postgres.application_url,
            caller_scope,
            str(task.task_id),
            result_queue,
        ),
    )
    try:
        process.start()
        assert result_queue.get(timeout=30) == "prepared"
        process.kill()
        process.join(timeout=15)
        assert process.exitcode == -signal.SIGKILL

        await asyncio.sleep(1.1)
        async with caller_transaction(session_factory, caller_scope) as session:
            repository = TaskRepository(session)
            acquired = await repository.acquire(task.key, "worker-successor", 30)
            assert acquired is not None
            successor = acquired.current_lease()
            recovered = await repository.recover_attempt(successor)
            assert recovered is not None
            assert recovered.state is AttemptState.CANCELLED
            await repository.prepare_attempt(successor)
            authorized = await repository.authorize_send(successor)
            assert authorized.state is AttemptState.SEND_AUTHORIZED
            completed = await repository.complete_attempt(
                successor,
                TaskOutcome(
                    status=TaskStatus.SUCCEEDED,
                    result_ref="result://recovered",
                    result_digest=DIGEST,
                ),
            )
            assert completed.state is AttemptState.SUCCEEDED
        async with caller_transaction(session_factory, caller_scope) as session:
            stored = await TaskRepository(session).get(task.key)
            assert stored is not None
            assert stored.status is TaskStatus.SUCCEEDED
            attempts = await session.execute(
                text(
                    "SELECT state, authorized_at IS NOT NULL "
                    "FROM kernel_tasks.task_attempts ORDER BY attempt"
                )
            )
            assert attempts.all() == [("CANCELLED", False), ("SUCCEEDED", True)]
    finally:
        _stop_process(process)
        result_queue.close()
        result_queue.join_thread()


@pytest.mark.asyncio
async def test_sigkill_rolls_back_uncommitted_projection_inbox_and_cursor(
    kernel_postgres, session_factory, caller_scope
) -> None:
    await ensure_projection(kernel_postgres)
    aggregate = aggregate_for(caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        event = await EventLogRepository(session).append(event_draft(aggregate, "event-1"))
    consumer = "killed-consumer"
    context = multiprocessing.get_context("spawn")
    result_queue = context.Queue()
    process = context.Process(
        target=uncommitted_consumer_worker,
        args=(kernel_postgres.application_url, caller_scope, event, consumer, result_queue),
    )
    try:
        process.start()
        assert result_queue.get(timeout=30) == "projection-written"
        process.kill()
        process.join(timeout=15)
        assert process.exitcode == -signal.SIGKILL

        async with caller_transaction(session_factory, caller_scope) as session:
            repository = ConsumerRepository(session, consumer)
            assert await repository.cursor_seq(aggregate) is None
            assert await projection_count(session, consumer) == 0
            inbox = await session.execute(text("SELECT count(*) FROM kernel_events.consumer_inbox"))
            assert inbox.scalar_one() == 0
            recovered = await repository.deliver(event, projection_for(consumer))
            assert recovered.status is DeliveryStatus.APPLIED
            assert await repository.cursor_seq(aggregate) == 1
            assert await projection_count(session, consumer) == 1
            duplicate = await repository.deliver(event, projection_for(consumer))
            assert duplicate.status is DeliveryStatus.DUPLICATE
            assert await projection_count(session, consumer) == 1
    finally:
        _stop_process(process)
        result_queue.close()
        result_queue.join_thread()


async def _recover_prepare_race(kernel_postgres, session_factory, caller_scope, task, successor):
    sink = 0

    async def recover():
        async with caller_transaction(session_factory, caller_scope) as session:
            return await TaskRepository(session).recover_attempt(successor)

    async def prepare_and_send():
        nonlocal sink
        async with caller_transaction(session_factory, caller_scope) as session:
            repository = TaskRepository(session)
            prepared = await repository.prepare_attempt(successor)
            await repository.authorize_send(successor)
            sink += 1
            return prepared

    admin = create_async_engine(kernel_postgres.administrator_url, poolclass=NullPool)
    lock_connection = await admin.connect()
    pending = []
    try:
        await lock_connection.execute(
            text("SELECT task_id FROM kernel_tasks.tasks WHERE task_id = :task_id FOR UPDATE"),
            {"task_id": task.task_id},
        )
        pending = [asyncio.create_task(recover()), asyncio.create_task(prepare_and_send())]
        blocked = {"recover_attempt": 0, "prepare_attempt": 0}
        for _ in range(100):
            async with admin.connect() as activity:
                for function in blocked:
                    result = await activity.execute(
                        text(
                            "SELECT count(*) FROM pg_stat_activity "
                            "WHERE datname = current_database() "
                            "AND query LIKE :query AND wait_event_type = 'Lock'"
                        ),
                        {"query": f"%kernel_tasks.{function}%"},
                    )
                    blocked[function] = result.scalar_one()
            if all(count == 1 for count in blocked.values()):
                break
            await asyncio.sleep(0.05)
        assert blocked == {"recover_attempt": 1, "prepare_attempt": 1}
        await lock_connection.rollback()
        recovered, prepared = await asyncio.wait_for(
            asyncio.gather(*pending, return_exceptions=True), timeout=15
        )
    finally:
        for operation in pending:
            if not operation.done():
                operation.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        await lock_connection.close()
        await admin.dispose()

    return recovered, prepared, sink


@pytest.mark.asyncio
async def test_concurrent_successor_recover_and_prepare_cannot_skip_reconciliation(
    kernel_postgres, session_factory, caller_scope
) -> None:
    task = await _create_task(session_factory, caller_scope)
    async with caller_transaction(session_factory, caller_scope) as session:
        repository = TaskRepository(session)
        acquired = await repository.acquire(task.key, "worker-a", 1)
        assert acquired is not None
        lease = acquired.current_lease()
        await repository.prepare_attempt(lease)
        await repository.authorize_send(lease)

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        acquired = await TaskRepository(session).acquire(task.key, "worker-b", 1)
        assert acquired is not None and acquired.attempt == SECOND_ATTEMPT

    await asyncio.sleep(1.1)
    async with caller_transaction(session_factory, caller_scope) as session:
        acquired = await TaskRepository(session).acquire(task.key, "worker-c", 30)
        assert acquired is not None
        successor = acquired.current_lease()

    recovered, prepared, sink = await _recover_prepare_race(
        kernel_postgres, session_factory, caller_scope, task, successor
    )

    assert isinstance(recovered, TaskAttempt) and recovered.state is AttemptState.OUTCOME_UNKNOWN
    assert isinstance(prepared, (StaleLeaseError, InvalidAttemptStateError))
    assert sink == 0

    async with caller_transaction(session_factory, caller_scope) as session:
        current = await TaskRepository(session).get(task.key)
        assert current is not None and current.status is TaskStatus.OUTCOME_UNKNOWN
        attempts = await session.execute(
            text("SELECT attempt, state FROM kernel_tasks.task_attempts ORDER BY attempt")
        )
        assert attempts.all() == [(1, "OUTCOME_UNKNOWN")]
