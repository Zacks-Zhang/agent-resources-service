from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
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
    assert accelerator.observed == 1
    settled = await guard.settle(accepted, QuotaOutcome.OUTCOME_UNKNOWN)
    assert settled.state is QuotaState.OUTCOME_UNKNOWN
    assert (await guard.release(accepted)).state is QuotaState.RELEASED


@pytest.mark.asyncio
async def test_accelerator_can_reject_early_and_failure_falls_back_to_database() -> None:
    cmd = command()
    denied_store = Store(reservation(cmd))
    with pytest.raises(QuotaExceededError):
        await QuotaGuard(denied_store, Accelerator(allowed=False)).reserve(cmd)
    assert denied_store.reserve_calls == 0

    failed_store = Store(reservation(cmd))
    failed = Accelerator(fail=True)
    result = await QuotaGuard(failed_store, failed).reserve(cmd)
    assert result.state is QuotaState.RESERVED
    assert failed_store.reserve_calls == 1


@pytest.mark.asyncio
async def test_database_rejection_and_invalid_timeout() -> None:
    cmd = command()
    accepted = await QuotaGuard(Store(reservation(cmd))).reserve(cmd)
    assert accepted.state is QuotaState.RESERVED
    with pytest.raises(QuotaExceededError):
        await QuotaGuard(Store(None)).reserve(cmd)
    with pytest.raises(ValueError):
        QuotaGuard(Store(None), accelerator_timeout_seconds=0)
    for timeout in (float("nan"), float("inf")):
        with pytest.raises(ValueError):
            QuotaGuard(Store(None), accelerator_timeout_seconds=timeout)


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
