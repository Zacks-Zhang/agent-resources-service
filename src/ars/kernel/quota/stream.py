from __future__ import annotations

import asyncio
import contextlib
import math
from collections import deque

from .models import BackpressureError, BackpressureReason

_MAX_ITEMS = 100_000
_MAX_WAITERS = 100_000
_MAX_WAIT_SECONDS = 30.0


class BoundedStreamQueue[T]:
    """A bounded item buffer whose producer and consumer waiter sets are explicit."""

    def __init__(self, *, max_items: int, max_waiters: int) -> None:
        if (
            isinstance(max_items, bool)
            or not isinstance(max_items, int)
            or not 1 <= max_items <= _MAX_ITEMS
        ):
            raise ValueError("max_items must be between 1 and 100000")
        if (
            isinstance(max_waiters, bool)
            or not isinstance(max_waiters, int)
            or not 0 <= max_waiters <= _MAX_WAITERS
        ):
            raise ValueError("max_waiters must be between 0 and 100000")
        self._max_items = max_items
        self._max_waiters = max_waiters
        self._items: deque[T] = deque()
        self._put_waiters: deque[asyncio.Future[None]] = deque()
        self._get_waiters: deque[asyncio.Future[None]] = deque()
        self._closed = False
        self._cancelled = False

    @property
    def size(self) -> int:
        return len(self._items)

    @property
    def waiter_count(self) -> int:
        return len(self._put_waiters) + len(self._get_waiters)

    def put_nowait(self, item: T) -> None:
        if self._closed or self._cancelled:
            raise BackpressureError(BackpressureReason.CLOSED)
        if len(self._items) >= self._max_items:
            raise BackpressureError(BackpressureReason.QUEUE_FULL, retry_after_seconds=0)
        self._items.append(item)
        self._wake_one(self._get_waiters)

    async def put(
        self,
        item: T,
        *,
        deadline: float | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        wait_deadline, expiry_reason = self._admission_deadline(
            deadline=deadline, timeout_seconds=timeout_seconds
        )
        while True:
            if self._closed or self._cancelled:
                raise BackpressureError(BackpressureReason.CLOSED)
            if len(self._items) < self._max_items:
                self.put_nowait(item)
                return
            await self._wait_for_capacity(
                self._put_waiters, deadline=wait_deadline, expiry_reason=expiry_reason
            )

    def get_nowait(self) -> T:
        if not self._items:
            if self._closed or self._cancelled:
                raise BackpressureError(BackpressureReason.CLOSED)
            raise BackpressureError(BackpressureReason.QUEUE_EMPTY, retry_after_seconds=0)
        item = self._items.popleft()
        self._wake_one(self._put_waiters)
        return item

    async def get(
        self, *, deadline: float | None = None, timeout_seconds: float | None = None
    ) -> T:
        wait_deadline, expiry_reason = self._admission_deadline(
            deadline=deadline, timeout_seconds=timeout_seconds
        )
        while True:
            if self._items:
                return self.get_nowait()
            if self._closed or self._cancelled:
                raise BackpressureError(BackpressureReason.CLOSED)
            await self._wait_for_capacity(
                self._get_waiters, deadline=wait_deadline, expiry_reason=expiry_reason
            )

    def close(self) -> None:
        self._closed = True
        self._wake_all(self._put_waiters)
        self._wake_all(self._get_waiters)

    def cancel(self) -> None:
        self._cancelled = True
        self._closed = True
        self._items.clear()
        self._wake_all(self._put_waiters)
        self._wake_all(self._get_waiters)

    async def _wait_for_capacity(
        self,
        waiters: deque[asyncio.Future[None]],
        *,
        deadline: float,
        expiry_reason: BackpressureReason,
    ) -> None:
        if len(waiters) >= self._max_waiters:
            raise BackpressureError(BackpressureReason.WAITERS_FULL, retry_after_seconds=0)
        loop = asyncio.get_running_loop()
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise BackpressureError(expiry_reason, retry_after_seconds=0)
        waiter = loop.create_future()
        waiters.append(waiter)
        try:
            await asyncio.wait_for(waiter, timeout=remaining)
        except TimeoutError as error:
            self._remove_waiter(waiters, waiter)
            self._rehand_wakeup(waiters, waiter)
            raise BackpressureError(expiry_reason) from error
        except asyncio.CancelledError:
            self._remove_waiter(waiters, waiter)
            self._rehand_wakeup(waiters, waiter)
            raise

    @staticmethod
    def _admission_deadline(
        *, deadline: float | None, timeout_seconds: float | None
    ) -> tuple[float, BackpressureReason]:
        loop = asyncio.get_running_loop()
        now = loop.time()
        if timeout_seconds is None:
            timeout = _MAX_WAIT_SECONDS
        elif (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < 0
        ):
            raise ValueError("timeout_seconds must be finite and non-negative")
        else:
            timeout = min(_MAX_WAIT_SECONDS, timeout_seconds)
        wait_end = now + timeout
        if deadline is not None and (
            isinstance(deadline, bool)
            or not isinstance(deadline, (int, float))
            or not math.isfinite(deadline)
        ):
            raise ValueError("deadline must be finite")
        if deadline is not None and deadline <= wait_end:
            return deadline, BackpressureReason.DEADLINE_EXCEEDED
        return wait_end, BackpressureReason.WAIT_TIMEOUT

    @staticmethod
    def _remove_waiter(waiters: deque[asyncio.Future[None]], waiter: asyncio.Future[None]) -> None:
        if not waiter.done():
            waiter.cancel()
        with contextlib.suppress(ValueError):
            waiters.remove(waiter)

    @staticmethod
    def _rehand_wakeup(waiters: deque[asyncio.Future[None]], waiter: asyncio.Future[None]) -> None:
        if waiter.done() and not waiter.cancelled():
            BoundedStreamQueue._wake_one(waiters)

    @staticmethod
    def _wake_one(waiters: deque[asyncio.Future[None]]) -> None:
        while waiters:
            waiter = waiters.popleft()
            if not waiter.done():
                waiter.set_result(None)
                return

    @staticmethod
    def _wake_all(waiters: deque[asyncio.Future[None]]) -> None:
        while waiters:
            waiter = waiters.popleft()
            if not waiter.done():
                waiter.set_result(None)
