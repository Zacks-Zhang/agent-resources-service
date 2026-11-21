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

from ars.kernel.events import ConsumerRepository, DeliveryStatus, EventLogRepository
from ars.kernel.tasks import (
    AttemptState,
    InvalidAttemptStateError,
    StaleLeaseError,
    TaskOutcome,
    TaskRepository,
    TaskStatus,
)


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
    sink = context.Value("i", 0)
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
        assert sink.value == 0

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
            with sink.get_lock():
                sink.value += 1
            completed = await repository.complete_attempt(
                successor,
                TaskOutcome(
                    status=TaskStatus.SUCCEEDED,
                    result_ref="result://recovered",
                    result_digest=DIGEST,
                ),
            )
            assert completed.state is AttemptState.SUCCEEDED
        assert sink.value == 1
        async with caller_transaction(session_factory, caller_scope) as session:
            stored = await TaskRepository(session).get(task.key)
            assert stored is not None
            assert stored.status is TaskStatus.SUCCEEDED
            attempts = await session.execute(
                text("SELECT state FROM kernel_tasks.task_attempts ORDER BY attempt")
            )
            assert attempts.scalars().all() == ["CANCELLED", "SUCCEEDED"]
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
