from __future__ import annotations

import asyncio
import contextlib
import math
from collections import deque
from dataclasses import dataclass, field

from .models import (
    BackpressureError,
    BackpressureReason,
    BulkheadConfig,
    BulkheadStats,
    PartitionKey,
)


@dataclass
class _PartitionState:
    in_flight: int = 0
    waiters: deque[asyncio.Future[None]] = field(default_factory=deque)


class PartitionLease:
    def __init__(self, bulkhead: PartitionBulkhead, key: PartitionKey) -> None:
        self._bulkhead = bulkhead
        self._key = key
        self._released = False

    @property
    def released(self) -> bool:
        return self._released

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        self._bulkhead._release(self._key)

    async def __aenter__(self) -> PartitionLease:
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.release()


class PartitionBulkhead:
    """FIFO, per-partition admission. Empty partition state is always removed."""

    def __init__(self, config: BulkheadConfig) -> None:
        self._config = config
        self._states: dict[PartitionKey, _PartitionState] = {}

    async def enter(
        self,
        key: PartitionKey,
        *,
        deadline: float | None = None,
        timeout_seconds: float | None = None,
    ) -> PartitionLease:
        loop = asyncio.get_running_loop()
        timeout, deadline_limited = self._timeout(
            deadline=deadline, timeout_seconds=timeout_seconds, now=loop.time()
        )

        state = self._states.get(key)
        if state is None:
            state = _PartitionState()
            self._states[key] = state
        if state.in_flight < self._config.max_concurrency:
            state.in_flight += 1
            return PartitionLease(self, key)
        if len(state.waiters) >= self._config.max_waiters:
            self._remove_if_idle(key, state)
            raise BackpressureError(
                BackpressureReason.QUEUE_FULL,
                retry_after_seconds=self._config.wait_timeout_seconds,
            )

        waiter = loop.create_future()
        state.waiters.append(waiter)
        try:
            await asyncio.wait_for(waiter, timeout=timeout)
        except TimeoutError as error:
            self._discard_waiter(key, state, waiter)
            self._return_handed_slot(key, state, waiter)
            reason = (
                BackpressureReason.DEADLINE_EXCEEDED
                if deadline_limited
                else BackpressureReason.WAIT_TIMEOUT
            )
            raise BackpressureError(reason) from error
        except asyncio.CancelledError:
            self._discard_waiter(key, state, waiter)
            self._return_handed_slot(key, state, waiter)
            raise
        return PartitionLease(self, key)

    def stats(self, key: PartitionKey) -> BulkheadStats:
        state = self._states.get(key)
        if state is None:
            return BulkheadStats(in_flight=0, waiters=0)
        return BulkheadStats(in_flight=state.in_flight, waiters=len(state.waiters))

    def _release(self, key: PartitionKey) -> None:
        state = self._states[key]
        while state.waiters:
            waiter = state.waiters.popleft()
            if not waiter.done():
                waiter.set_result(None)
                return
        state.in_flight -= 1
        self._remove_if_idle(key, state)

    def _discard_waiter(
        self, key: PartitionKey, state: _PartitionState, waiter: asyncio.Future[None]
    ) -> None:
        if not waiter.done():
            waiter.cancel()
        with contextlib.suppress(ValueError):
            state.waiters.remove(waiter)
        self._remove_if_idle(key, state)

    def _return_handed_slot(
        self, key: PartitionKey, state: _PartitionState, waiter: asyncio.Future[None]
    ) -> None:
        if waiter.done() and not waiter.cancelled():
            while state.waiters:
                successor = state.waiters.popleft()
                if not successor.done():
                    successor.set_result(None)
                    return
            state.in_flight -= 1
            self._remove_if_idle(key, state)

    def _remove_if_idle(self, key: PartitionKey, state: _PartitionState) -> None:
        if state.in_flight == 0 and not state.waiters and self._states.get(key) is state:
            del self._states[key]

    def _timeout(
        self,
        *,
        deadline: float | None,
        timeout_seconds: float | None,
        now: float,
    ) -> tuple[float, bool]:
        timeout = self._config.wait_timeout_seconds
        if timeout_seconds is not None:
            if (
                isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds)
                or timeout_seconds < 0
            ):
                raise ValueError("timeout_seconds must be finite and non-negative")
            timeout = min(timeout, timeout_seconds)
        if deadline is None:
            return timeout, False
        if (
            isinstance(deadline, bool)
            or not isinstance(deadline, (int, float))
            or not math.isfinite(deadline)
        ):
            raise ValueError("deadline must be finite")
        remaining = deadline - now
        if remaining <= 0:
            raise BackpressureError(BackpressureReason.DEADLINE_EXCEEDED, retry_after_seconds=0)
        if remaining <= timeout:
            return remaining, True
        return timeout, False
