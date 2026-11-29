from __future__ import annotations

import asyncio

import pytest

from ars.kernel.quota import (
    BackpressureError,
    BackpressureReason,
    BulkheadConfig,
    PartitionBulkhead,
    PartitionKey,
)


def key(caller: str = "caller-1", domain: str = "mcp") -> PartitionKey:
    return PartitionKey("tenant-1", caller, domain)


@pytest.mark.asyncio
async def test_partition_isolation_and_context_release() -> None:
    bulkhead = PartitionBulkhead(BulkheadConfig(max_concurrency=1, max_waiters=0))
    first = await bulkhead.enter(key())
    async with first:
        assert bulkhead.stats(key()).in_flight == 1
        with pytest.raises(BackpressureError) as error:
            await bulkhead.enter(key())
        assert error.value.reason is BackpressureReason.QUEUE_FULL
        other = await bulkhead.enter(key(caller="caller-2"))
        other.release()
        other.release()
    assert bulkhead.stats(key()).in_flight == 0
    assert first.released


@pytest.mark.asyncio
async def test_fifo_waiters_and_deadline_paths() -> None:
    bulkhead = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=3, wait_timeout_seconds=1)
    )
    held = await bulkhead.enter(key())
    admitted: list[int] = []

    async def waiter(number: int) -> None:
        lease = await bulkhead.enter(key())
        admitted.append(number)
        lease.release()

    tasks = [asyncio.create_task(waiter(number)) for number in range(3)]
    await asyncio.sleep(0)
    expected_waiters = 3
    assert bulkhead.stats(key()).waiters == expected_waiters
    held.release()
    await asyncio.gather(*tasks)
    assert admitted == [0, 1, 2]

    loop = asyncio.get_running_loop()
    with pytest.raises(BackpressureError) as expired:
        await bulkhead.enter(key(), deadline=loop.time() - 1)
    assert expired.value.reason is BackpressureReason.DEADLINE_EXCEEDED
    with pytest.raises(ValueError):
        await bulkhead.enter(key(), timeout_seconds=-1)


@pytest.mark.asyncio
async def test_wait_timeout_and_cancellation_remove_waiters() -> None:
    bulkhead = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=1, wait_timeout_seconds=0.01)
    )
    held = await bulkhead.enter(key())
    with pytest.raises(BackpressureError) as timeout:
        await bulkhead.enter(key())
    assert timeout.value.reason is BackpressureReason.WAIT_TIMEOUT
    assert bulkhead.stats(key()).waiters == 0

    waiting = asyncio.create_task(bulkhead.enter(key()))
    await asyncio.sleep(0)
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert bulkhead.stats(key()).waiters == 0
    held.release()
    assert bulkhead.stats(key()).in_flight == 0


@pytest.mark.asyncio
async def test_cancellation_after_handoff_returns_slot_to_successor() -> None:
    bulkhead = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=2, wait_timeout_seconds=1)
    )
    held = await bulkhead.enter(key())
    first = asyncio.create_task(bulkhead.enter(key()))
    second = asyncio.create_task(bulkhead.enter(key()))
    await asyncio.sleep(0)
    held.release()
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    successor = await asyncio.wait_for(second, timeout=1)
    successor.release()
    assert bulkhead.stats(key()).in_flight == 0


@pytest.mark.asyncio
async def test_timeout_override_and_future_deadline() -> None:
    bulkhead = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=1, wait_timeout_seconds=1)
    )
    held = await bulkhead.enter(key())
    with pytest.raises(BackpressureError) as timeout:
        await bulkhead.enter(key(), timeout_seconds=0.001)
    assert timeout.value.reason is BackpressureReason.WAIT_TIMEOUT

    loop = asyncio.get_running_loop()
    with pytest.raises(BackpressureError) as deadline:
        await bulkhead.enter(key(), deadline=loop.time() + 0.001)
    assert deadline.value.reason is BackpressureReason.DEADLINE_EXCEEDED
    with pytest.raises(BackpressureError) as explicit:
        await bulkhead.enter(key(), deadline=loop.time() + 10, timeout_seconds=0.001)
    assert explicit.value.reason is BackpressureReason.WAIT_TIMEOUT
    held.release()


@pytest.mark.asyncio
async def test_handoff_skips_cancelled_and_completed_waiters() -> None:
    bulkhead = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=4, wait_timeout_seconds=1)
    )
    held = await bulkhead.enter(key())
    state = bulkhead._states[key()]
    loop = asyncio.get_running_loop()
    completed = loop.create_future()
    completed.set_result(None)
    active = loop.create_future()
    state.waiters.extend((completed, active))
    held.release()
    assert active.done()

    pending = loop.create_future()
    bulkhead._discard_waiter(key(), state, pending)
    bulkhead._return_handed_slot(key(), state, completed)
    assert bulkhead.stats(key()).in_flight == 0


@pytest.mark.asyncio
async def test_returned_slot_skips_completed_successors() -> None:
    bulkhead = PartitionBulkhead(BulkheadConfig(max_concurrency=1, max_waiters=2))
    _held = await bulkhead.enter(key())
    state = bulkhead._states[key()]
    loop = asyncio.get_running_loop()
    owner = loop.create_future()
    owner.set_result(None)
    completed = loop.create_future()
    completed.set_result(None)
    active = loop.create_future()
    state.waiters.extend((completed, active))
    bulkhead._return_handed_slot(key(), state, owner)
    assert active.done()
    bulkhead._return_handed_slot(key(), state, active)
    assert bulkhead.stats(key()).in_flight == 0


@pytest.mark.asyncio
async def test_caller_timeout_cannot_extend_server_limit() -> None:
    bulkhead = PartitionBulkhead(
        BulkheadConfig(max_concurrency=1, max_waiters=1, wait_timeout_seconds=0.02)
    )
    held = await bulkhead.enter(key())
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(BackpressureError) as timeout:
        await bulkhead.enter(key(), timeout_seconds=10)
    assert timeout.value.reason is BackpressureReason.WAIT_TIMEOUT
    maximum_elapsed = 0.2
    assert loop.time() - started < maximum_elapsed
    with pytest.raises(ValueError):
        await bulkhead.enter(key(), timeout_seconds=float("inf"))
    with pytest.raises(ValueError):
        await bulkhead.enter(key(), deadline=float("nan"))
    held.release()
