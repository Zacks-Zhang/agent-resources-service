from __future__ import annotations

import asyncio
from collections import deque
from typing import cast

import pytest

from ars.kernel.quota import BackpressureError, BackpressureReason, BoundedStreamQueue


@pytest.mark.asyncio
async def test_bounded_queue_wakes_consumers_and_producers() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=1)
    consumer = asyncio.create_task(queue.get())
    await asyncio.sleep(0)
    assert queue.waiter_count == 1
    queue.put_nowait(1)
    assert await consumer == 1

    queue.put_nowait(2)
    producer = asyncio.create_task(queue.put(3))
    await asyncio.sleep(0)
    assert queue.waiter_count == 1
    second = 2
    third = 3
    assert queue.get_nowait() == second
    await producer
    assert queue.get_nowait() == third
    assert queue.size == 0

    with pytest.raises(BackpressureError) as empty:
        queue.get_nowait()
    assert empty.value.reason is BackpressureReason.QUEUE_EMPTY


@pytest.mark.asyncio
async def test_slow_consumer_timeout_deadline_and_cancellation_cleanup() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=1)
    queue.put_nowait(1)
    with pytest.raises(BackpressureError) as timeout:
        await queue.put(2, timeout_seconds=0.01)
    assert timeout.value.reason is BackpressureReason.WAIT_TIMEOUT
    assert queue.waiter_count == 0

    producer = asyncio.create_task(queue.put(3))
    await asyncio.sleep(0)
    with pytest.raises(BackpressureError) as full:
        await queue.put(4)
    assert full.value.reason is BackpressureReason.WAITERS_FULL
    producer.cancel()
    with pytest.raises(asyncio.CancelledError):
        await producer
    assert queue.waiter_count == 0

    loop = asyncio.get_running_loop()
    with pytest.raises(BackpressureError) as deadline:
        await queue.put(5, deadline=loop.time() - 1)
    assert deadline.value.reason is BackpressureReason.DEADLINE_EXCEEDED
    with pytest.raises(ValueError):
        await queue.put(5, timeout_seconds=-1)


@pytest.mark.asyncio
async def test_waiter_full_for_get_and_close_or_cancel() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=1)
    first = asyncio.create_task(queue.get())
    await asyncio.sleep(0)
    with pytest.raises(BackpressureError) as full:
        await queue.get()
    assert full.value.reason is BackpressureReason.WAITERS_FULL
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert queue.waiter_count == 0

    queue.put_nowait(1)
    queue.close()
    assert queue.get_nowait() == 1
    with pytest.raises(BackpressureError) as closed:
        queue.get_nowait()
    assert closed.value.reason is BackpressureReason.CLOSED
    with pytest.raises(BackpressureError):
        queue.put_nowait(2)

    canceled = BoundedStreamQueue[int](max_items=1, max_waiters=1)
    canceled.put_nowait(1)
    canceled.cancel()
    assert canceled.size == 0
    with pytest.raises(BackpressureError):
        canceled.get_nowait()


@pytest.mark.asyncio
async def test_zero_waiter_capacity_rejects_without_allocation() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=0)
    queue.put_nowait(1)
    with pytest.raises(BackpressureError) as error:
        await queue.put(2)
    assert error.value.reason is BackpressureReason.WAITERS_FULL
    for args in ((0, 0), (1, -1)):
        with pytest.raises(ValueError):
            BoundedStreamQueue[int](max_items=args[0], max_waiters=args[1])
    for args in ((cast(int, True), 0), (cast(int, 1.5), 0), (1, cast(int, False))):
        with pytest.raises(ValueError):
            BoundedStreamQueue[int](max_items=args[0], max_waiters=args[1])


@pytest.mark.asyncio
async def test_closed_calls_full_put_and_deadline_override() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=1)
    queue.put_nowait(1)
    with pytest.raises(BackpressureError) as full:
        queue.put_nowait(2)
    assert full.value.reason is BackpressureReason.QUEUE_FULL

    loop = asyncio.get_running_loop()
    with pytest.raises(BackpressureError) as deadline:
        await queue.put(2, deadline=loop.time() + 0.001)
    assert deadline.value.reason is BackpressureReason.DEADLINE_EXCEEDED
    with pytest.raises(BackpressureError) as explicit:
        await queue.put(2, deadline=loop.time() + 10, timeout_seconds=0.001)
    assert explicit.value.reason is BackpressureReason.WAIT_TIMEOUT

    queue.close()
    with pytest.raises(BackpressureError):
        await queue.put(3)
    assert queue.get_nowait() == 1
    with pytest.raises(BackpressureError):
        await queue.get()


@pytest.mark.asyncio
async def test_waiter_wake_skips_cancelled_futures() -> None:
    loop = asyncio.get_running_loop()
    canceled = loop.create_future()
    canceled.cancel()
    active = loop.create_future()
    pending = loop.create_future()
    BoundedStreamQueue._remove_waiter(deque([pending]), pending)
    BoundedStreamQueue._wake_one(deque([canceled, active]))
    assert active.done()
    all_waiters = deque[asyncio.Future[None]]([canceled, loop.create_future()])
    BoundedStreamQueue._wake_all(all_waiters)
    assert not all_waiters


@pytest.mark.asyncio
async def test_cancelled_woken_producers_hand_capacity_to_successor() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=2)
    queue.put_nowait(1)
    first = asyncio.create_task(queue.put(2))
    second = asyncio.create_task(queue.put(3))
    await asyncio.sleep(0)
    assert queue.get_nowait() == 1
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    await asyncio.wait_for(second, timeout=1)
    third = 3
    assert queue.get_nowait() == third


@pytest.mark.asyncio
async def test_cancelled_woken_consumers_hand_item_to_successor() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=2)
    first = asyncio.create_task(queue.get())
    second = asyncio.create_task(queue.get())
    await asyncio.sleep(0)
    queue.put_nowait(7)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    seventh = 7
    assert await asyncio.wait_for(second, timeout=1) == seventh


@pytest.mark.asyncio
async def test_timed_out_woken_waiter_hands_off_to_successor() -> None:
    loop = asyncio.get_running_loop()
    resolved = loop.create_future()
    resolved.set_result(None)
    successor = loop.create_future()
    BoundedStreamQueue._rehand_wakeup(deque([successor]), resolved)
    assert successor.done()


@pytest.mark.asyncio
async def test_relative_timeout_is_cumulative_across_wakeups() -> None:
    queue = BoundedStreamQueue[int](max_items=1, max_waiters=2)
    loop = asyncio.get_running_loop()
    short_wait = 0.2
    maximum_elapsed = 0.3
    first = asyncio.create_task(queue.get(timeout_seconds=short_wait))
    second = asyncio.create_task(queue.get(timeout_seconds=short_wait))
    await asyncio.sleep(0)
    started = loop.time()
    queue.put_nowait(1)
    assert queue.get_nowait() == 1
    with pytest.raises(BackpressureError) as timeout:
        await first
    elapsed = loop.time() - started
    assert timeout.value.reason is BackpressureReason.WAIT_TIMEOUT
    assert elapsed < maximum_elapsed
    with pytest.raises(BackpressureError):
        await second


@pytest.mark.asyncio
async def test_stream_wait_is_capped_and_rejects_non_finite_values() -> None:
    loop = asyncio.get_running_loop()
    deadline, reason = BoundedStreamQueue._admission_deadline(deadline=None, timeout_seconds=10_000)
    expected_cap = 30.0
    assert deadline - loop.time() <= expected_cap
    assert reason is BackpressureReason.WAIT_TIMEOUT
    with pytest.raises(ValueError):
        BoundedStreamQueue._admission_deadline(deadline=None, timeout_seconds=float("inf"))
    with pytest.raises(ValueError):
        BoundedStreamQueue._admission_deadline(deadline=float("nan"), timeout_seconds=1)
