from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import uuid4

import pytest

from ars.kernel.quota import (
    PartitionKey,
    QuotaCommand,
    QuotaExceededError,
    QuotaGuard,
    QuotaOutcome,
    QuotaReservation,
    QuotaState,
)


class Store:
    def __init__(self, result: QuotaReservation | None) -> None:
        self.result = result
        self.reserve_calls = 0

    async def reserve(self, command: QuotaCommand) -> QuotaReservation | None:
        self.reserve_calls += 1
        return self.result

    async def settle(
        self, reservation: QuotaReservation, outcome: QuotaOutcome
    ) -> QuotaReservation:
        return QuotaReservation(
            reservation.partition,
            reservation.request_id,
            reservation.units,
            QuotaState.OUTCOME_UNKNOWN
            if outcome is QuotaOutcome.OUTCOME_UNKNOWN
            else QuotaState.COMMITTED,
            reservation.expires_at,
            outcome,
        )

    async def release(self, reservation: QuotaReservation) -> QuotaReservation:
        return QuotaReservation(
            reservation.partition,
            reservation.request_id,
            reservation.units,
            QuotaState.RELEASED,
            reservation.expires_at,
        )


class Accelerator:
    def __init__(self, *, allowed: bool = True, fail: bool = False) -> None:
        self.allowed = allowed
        self.fail = fail
        self.observed = 0

    async def precheck(self, command: QuotaCommand) -> bool:
        if self.fail:
            raise ConnectionError("redis secret token")
        return self.allowed

    async def observe(self, command: QuotaCommand) -> None:
        self.observed += 1
        if self.fail:
            raise ConnectionError("redis secret token")


class BlockingStore(Store):
    def __init__(self, result: QuotaReservation) -> None:
        super().__init__(result)
        self.started = asyncio.Event()
        self.release_event = asyncio.Event()

    async def reserve(self, command: QuotaCommand) -> QuotaReservation | None:
        self.started.set()
        await self.release_event.wait()
        return self.result


def command() -> QuotaCommand:
    return QuotaCommand(PartitionKey("tenant-1", "caller-1", "model"), uuid4(), 1, 10, 60, 30)


def reservation(cmd: QuotaCommand) -> QuotaReservation:
    return QuotaReservation(
        cmd.partition,
        cmd.request_id,
        cmd.units,
        QuotaState.RESERVED,
        datetime.now(UTC) + timedelta(seconds=30),
    )


@pytest.mark.asyncio
async def test_guard_uses_database_outcome_and_accelerator_only_as_hint() -> None:
    cmd = command()
    accepted = reservation(cmd)
    store = Store(accepted)
    accelerator = Accelerator()
    guard = QuotaGuard(store, accelerator)
    assert await guard.reserve(cmd) == accepted
    assert await guard.flush_observers(1)
    assert accelerator.observed == 1
    settled = await guard.settle(accepted, QuotaOutcome.OUTCOME_UNKNOWN)
    assert settled.state is QuotaState.OUTCOME_UNKNOWN
    assert (await guard.release(accepted)).state is QuotaState.RELEASED
    await guard.close()


@pytest.mark.asyncio
async def test_accelerator_can_reject_early_and_failure_falls_back_to_database() -> None:
    cmd = command()
    denied_store = Store(reservation(cmd))
    denied_guard = QuotaGuard(denied_store, Accelerator(allowed=False))
    with pytest.raises(QuotaExceededError):
        await denied_guard.reserve(cmd)
    assert denied_store.reserve_calls == 0
    await denied_guard.close()

    failed_store = Store(reservation(cmd))
    failed = Accelerator(fail=True)
    failed_guard = QuotaGuard(failed_store, failed)
    result = await failed_guard.reserve(cmd)
    assert await failed_guard.flush_observers(1)
    assert result.state is QuotaState.RESERVED
    assert failed_store.reserve_calls == 1
    assert failed_guard.observer_failure_count == 1
    await failed_guard.close()


@pytest.mark.asyncio
async def test_database_rejection_and_invalid_timeout() -> None:
    cmd = command()
    accepted_guard = QuotaGuard(Store(reservation(cmd)))
    accepted = await accepted_guard.reserve(cmd)
    assert accepted.state is QuotaState.RESERVED
    await accepted_guard.close()
    with pytest.raises(QuotaExceededError):
        await QuotaGuard(Store(None)).reserve(cmd)
    with pytest.raises(ValueError):
        QuotaGuard(Store(None), accelerator_timeout_seconds=0)
    for timeout in (float("nan"), float("inf")):
        with pytest.raises(ValueError):
            QuotaGuard(Store(None), accelerator_timeout_seconds=timeout)
    for limit in (0, True):
        with pytest.raises(ValueError):
            QuotaGuard(Store(None), max_observer_tasks=limit)
    idle_guard = QuotaGuard(Store(None))
    assert await idle_guard.flush_observers(0)
    for timeout in (-1, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            await idle_guard.flush_observers(cast(float, timeout))
    await idle_guard.close()


@pytest.mark.asyncio
async def test_cancellation_is_not_swallowed_by_accelerator() -> None:
    class Slow:
        async def precheck(self, command: QuotaCommand) -> bool:
            await asyncio.sleep(10)
            return True

        async def observe(self, command: QuotaCommand) -> None:
            return

    cmd = command()
    task = asyncio.create_task(QuotaGuard(Store(reservation(cmd)), Slow()).reserve(cmd))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_slow_observe_does_not_delay_reserve_and_tasks_are_bounded() -> None:
    class SlowObserve:
        def __init__(self) -> None:
            self.started = asyncio.Event()

        async def precheck(self, command: QuotaCommand) -> bool:
            return True

        async def observe(self, command: QuotaCommand) -> None:
            self.started.set()
            await asyncio.sleep(10)

    cmd = command()
    accelerator = SlowObserve()
    guard = QuotaGuard(Store(reservation(cmd)), accelerator, max_observer_tasks=1)
    started = time.perf_counter()
    assert await guard.reserve(cmd) is not None
    await accelerator.started.wait()
    assert await guard.reserve(cmd) is not None
    elapsed = time.perf_counter() - started
    maximum_elapsed = 0.1
    assert elapsed < maximum_elapsed
    assert guard.observer_dropped_count == 1
    assert not await guard.flush_observers(0.01)
    await guard.close()


@pytest.mark.asyncio
async def test_close_fences_inflight_reserve_from_scheduling_observer() -> None:
    cmd = command()
    store = BlockingStore(reservation(cmd))
    accelerator = Accelerator()
    guard = QuotaGuard(store, accelerator)
    reserving = asyncio.create_task(guard.reserve(cmd))
    await store.started.wait()
    await guard.close()
    store.release_event.set()
    assert await reserving is not None
    assert await guard.flush_observers(0.05)
    assert accelerator.observed == 0
    with pytest.raises(RuntimeError):
        await guard.reserve(command())
