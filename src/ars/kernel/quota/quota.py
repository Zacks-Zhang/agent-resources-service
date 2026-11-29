from __future__ import annotations

import asyncio
import math
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol, cast
from uuid import UUID

from sqlalchemy import Result, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from .models import (
    PartitionKey,
    QuotaCommand,
    QuotaConflictError,
    QuotaExceededError,
    QuotaOutcome,
    QuotaReservation,
    QuotaState,
    QuotaUnavailableError,
)

_MAX_OBSERVER_TASKS = 10_000


class QuotaAccelerator(Protocol):
    """A volatile pre-check. It may reject early and may never become the final bill."""

    async def precheck(self, command: QuotaCommand) -> bool: ...

    async def observe(self, command: QuotaCommand) -> None: ...


class QuotaStore(Protocol):
    async def reserve(self, command: QuotaCommand) -> QuotaReservation | None: ...

    async def settle(
        self, reservation: QuotaReservation, outcome: QuotaOutcome
    ) -> QuotaReservation: ...

    async def release(self, reservation: QuotaReservation) -> QuotaReservation: ...


def _reservation(row: Mapping[str, object], partition: PartitionKey) -> QuotaReservation:
    outcome = row["outcome"]
    expires_at = row["expires_at"]
    if not isinstance(expires_at, datetime):
        raise TypeError("database returned an invalid expiry")
    return QuotaReservation(
        partition=partition,
        request_id=cast(UUID, row["request_id"]),
        units=cast(int, row["units"]),
        state=QuotaState(cast(str, row["state"])),
        expires_at=expires_at,
        outcome=QuotaOutcome(cast(str, outcome)) if outcome is not None else None,
    )


class QuotaRepository:
    """PostgreSQL-backed quota commands; the surrounding caller owns the transaction."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _execute(self, statement: str, parameters: Mapping[str, object]) -> Result[Any]:
        try:
            return await self._session.execute(text(statement), dict(parameters))
        except DBAPIError as error:
            if getattr(error.orig, "sqlstate", "") in {"Q0001", "Q0002", "Q0003", "Q0004"}:
                raise QuotaConflictError from None
            raise QuotaUnavailableError from None

    async def reserve(self, command: QuotaCommand) -> QuotaReservation | None:
        result = await self._execute(
            """SELECT accepted, request_id, units, state, expires_at, outcome
                FROM kernel_quota.reserve_quota(
                    :tenant_id, :caller_id, :domain, :request_id, :units,
                    :limit_units, :window_seconds, :lease_seconds
                )""",
            {
                "tenant_id": command.partition.tenant_id,
                "caller_id": command.partition.caller_id,
                "domain": command.partition.domain,
                "request_id": command.request_id,
                "units": command.units,
                "limit_units": command.limit,
                "window_seconds": command.window_seconds,
                "lease_seconds": command.lease_seconds,
            },
        )
        row = result.mappings().one()
        if not row["accepted"]:
            return None
        return _reservation(row, command.partition)

    async def settle(
        self, reservation: QuotaReservation, outcome: QuotaOutcome
    ) -> QuotaReservation:
        result = await self._execute(
            """SELECT request_id, units, state, expires_at, outcome
                FROM kernel_quota.settle_quota(
                    :tenant_id, :caller_id, :request_id, :outcome
                )""",
            {
                "tenant_id": reservation.partition.tenant_id,
                "caller_id": reservation.partition.caller_id,
                "request_id": reservation.request_id,
                "outcome": outcome.value,
            },
        )
        return _reservation(result.mappings().one(), reservation.partition)

    async def release(self, reservation: QuotaReservation) -> QuotaReservation:
        result = await self._execute(
            """SELECT request_id, units, state, expires_at, outcome
                FROM kernel_quota.release_quota(
                    :tenant_id, :caller_id, :request_id
                )""",
            {
                "tenant_id": reservation.partition.tenant_id,
                "caller_id": reservation.partition.caller_id,
                "request_id": reservation.request_id,
            },
        )
        return _reservation(result.mappings().one(), reservation.partition)


class QuotaGuard:
    def __init__(
        self,
        store: QuotaStore,
        accelerator: QuotaAccelerator | None = None,
        *,
        accelerator_timeout_seconds: float = 0.05,
        max_observer_tasks: int = 16,
    ) -> None:
        if (
            isinstance(accelerator_timeout_seconds, bool)
            or not isinstance(accelerator_timeout_seconds, (int, float))
            or not math.isfinite(accelerator_timeout_seconds)
            or accelerator_timeout_seconds <= 0
        ):
            raise ValueError("accelerator_timeout_seconds must be finite and positive")
        if (
            isinstance(max_observer_tasks, bool)
            or not isinstance(max_observer_tasks, int)
            or not 1 <= max_observer_tasks <= _MAX_OBSERVER_TASKS
        ):
            raise ValueError("max_observer_tasks must be between 1 and 10000")
        self._store = store
        self._accelerator = accelerator
        self._accelerator_timeout = accelerator_timeout_seconds
        self._max_observer_tasks = max_observer_tasks
        self._observer_tasks: set[asyncio.Task[None]] = set()
        self._observer_dropped = 0
        self._observer_failures = 0
        self._closed = False

    async def reserve(self, command: QuotaCommand) -> QuotaReservation:
        if self._closed:
            raise RuntimeError("quota guard is closed")
        if self._accelerator is not None:
            try:
                async with asyncio.timeout(self._accelerator_timeout):
                    allowed = await self._accelerator.precheck(command)
            except Exception:
                allowed = True
            if not allowed:
                raise QuotaExceededError(retry_after_seconds=command.window_seconds)
        reservation = await self._store.reserve(command)
        if reservation is None:
            raise QuotaExceededError(retry_after_seconds=command.window_seconds)
        if self._accelerator is not None:
            self._schedule_observe(command)
        return reservation

    @property
    def observer_dropped_count(self) -> int:
        return self._observer_dropped

    @property
    def observer_failure_count(self) -> int:
        return self._observer_failures

    async def flush_observers(self, timeout_seconds: float) -> bool:
        timeout = self._timer_value("timeout_seconds", timeout_seconds)
        tasks = tuple(self._observer_tasks)
        if not tasks:
            return True
        _, pending = await asyncio.wait(tasks, timeout=timeout)
        return not pending

    async def close(self) -> None:
        self._closed = True
        tasks = tuple(self._observer_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def settle(
        self, reservation: QuotaReservation, outcome: QuotaOutcome
    ) -> QuotaReservation:
        return await self._store.settle(reservation, outcome)

    async def release(self, reservation: QuotaReservation) -> QuotaReservation:
        return await self._store.release(reservation)

    def _schedule_observe(self, command: QuotaCommand) -> None:
        if self._closed:
            self._observer_dropped += 1
            return
        if len(self._observer_tasks) >= self._max_observer_tasks:
            self._observer_dropped += 1
            return
        task = asyncio.get_running_loop().create_task(self._observe(command))
        self._observer_tasks.add(task)
        task.add_done_callback(self._observer_tasks.discard)

    async def _observe(self, command: QuotaCommand) -> None:
        assert self._accelerator is not None
        try:
            async with asyncio.timeout(self._accelerator_timeout):
                await self._accelerator.observe(command)
        except Exception:
            self._observer_failures += 1

    @staticmethod
    def _timer_value(name: str, value: float) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        ):
            raise ValueError(f"{name} must be finite and non-negative")
        return float(value)
