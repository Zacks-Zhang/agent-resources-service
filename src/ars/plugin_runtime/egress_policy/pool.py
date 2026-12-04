from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from http.cookiejar import Cookie, CookieJar

import httpx

from .errors import EgressError, EgressErrorCode
from .models import PoolKey, PoolLimits, PoolStats

ClientFactory = Callable[[PoolKey, PoolLimits], httpx.AsyncClient]


class _DiscardCookieJar(CookieJar):
    def set_cookie(self, cookie: Cookie) -> None:
        del cookie


def _abandon_acquire(state: _PoolState, acquired: bool) -> None:
    if acquired:
        state.semaphore.release()
    state.waiters -= 1


@dataclass(slots=True)
class _PoolState:
    client: httpx.AsyncClient
    semaphore: asyncio.Semaphore
    in_flight: int = 0
    waiters: int = 0
    faulted_until: float = 0.0
    active_leases: int = 0
    closing: bool = False
    drain: asyncio.Event = field(default_factory=asyncio.Event)


def _client(key: PoolKey, limits: PoolLimits) -> httpx.AsyncClient:
    del key
    http_limits = httpx.Limits(
        max_connections=limits.max_connections,
        max_keepalive_connections=limits.max_keepalive_connections,
    )
    return httpx.AsyncClient(
        trust_env=False,
        follow_redirects=False,
        cookies=_DiscardCookieJar(),
        headers={"accept-encoding": "gzip"},
        limits=http_limits,
        transport=httpx.AsyncHTTPTransport(retries=0, limits=http_limits),
    )


class PoolLease:
    def __init__(self, pool: IsolatedHttpPool, key: PoolKey) -> None:
        self._pool = pool
        self._key = key
        self._released = False
        self.client = pool._states[key].client

    async def report_failure(self) -> None:
        if not self._released:
            await self._pool.report_failure(self._key)

    async def report_success(self) -> None:
        if not self._released:
            await self._pool.report_success(self._key)

    async def release(self) -> None:
        if self._released:
            return
        self._released = True
        await self._pool._release(self._key)

    async def __aenter__(self) -> PoolLease:
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> None:
        await self.release()


class IsolatedHttpPool:
    """Bounded clients partitioned by domain, provider, and caller."""

    def __init__(
        self,
        limits: PoolLimits | None = None,
        *,
        client_factory: ClientFactory = _client,
    ) -> None:
        self.limits = limits or PoolLimits()
        self._factory = client_factory
        self._states: dict[PoolKey, _PoolState] = {}
        self._lock = asyncio.Lock()
        self._closed = False

    async def acquire(self, key: PoolKey) -> PoolLease:
        async with self._lock:
            if self._closed:
                raise EgressError(EgressErrorCode.UNAVAILABLE)
            state = self._state(key)
            if state.closing:
                raise EgressError(EgressErrorCode.UNAVAILABLE)
            now = asyncio.get_running_loop().time()
            if state.faulted_until > now:
                raise EgressError(EgressErrorCode.UNAVAILABLE)
            state.waiters += 1
        acquired = False
        try:
            async with asyncio.timeout(self.limits.acquire_timeout_seconds):
                await state.semaphore.acquire()
                # No await between the permit transfer and this ownership mark.
                acquired = True
        except BaseException as error:
            _abandon_acquire(state, acquired)
            if isinstance(error, TimeoutError):
                raise EgressError(EgressErrorCode.UNAVAILABLE) from error
            raise
        waiter_counted = True
        try:
            async with self._lock:
                state.waiters -= 1
                waiter_counted = False
                if self._closed or state.closing:
                    raise EgressError(EgressErrorCode.UNAVAILABLE)
                state.in_flight += 1
                state.active_leases += 1
                state.drain.clear()
        except BaseException:
            if waiter_counted:
                state.waiters -= 1
            state.semaphore.release()
            raise
        return PoolLease(self, key)

    def _state(self, key: PoolKey) -> _PoolState:
        state = self._states.get(key)
        if state is None:
            if len(self._states) >= self.limits.max_partitions:
                raise EgressError(EgressErrorCode.UNAVAILABLE)
            state = _PoolState(
                client=self._factory(key, self.limits),
                semaphore=asyncio.Semaphore(self.limits.max_connections),
            )
            self._states[key] = state
        return state

    async def _release(self, key: PoolKey) -> None:
        async with self._lock:
            state = self._states[key]
            state.semaphore.release()
            state.in_flight -= 1
            state.active_leases -= 1
            if state.active_leases == 0:
                state.drain.set()

    async def report_failure(self, key: PoolKey) -> None:
        async with self._lock:
            state = self._states.get(key)
            if state is not None:
                now = asyncio.get_running_loop().time()
                state.faulted_until = now + self.limits.fault_cooldown_seconds

    async def report_success(self, key: PoolKey) -> None:
        async with self._lock:
            state = self._states.get(key)
            if state is not None:
                state.faulted_until = 0.0

    def stats(self, key: PoolKey) -> PoolStats:
        state = self._states.get(key)
        if state is None:
            return PoolStats(in_flight=0, waiters=0, faulted=False)
        faulted = state.faulted_until > asyncio.get_running_loop().time()
        return PoolStats(state.in_flight, state.waiters, faulted)

    async def close_pool(self, key: PoolKey) -> None:
        async with self._lock:
            state = self._states.get(key)
            if state is None:
                return
            state.closing = True
            if state.active_leases == 0:
                state.drain.set()
        await state.drain.wait()
        async with self._lock:
            if self._states.get(key) is state:
                self._states.pop(key)
        await state.client.aclose()

    async def close(self) -> None:
        async with self._lock:
            if self._closed:
                return
            self._closed = True
            keys = tuple(self._states)
        await asyncio.gather(*(self.close_pool(key) for key in keys))
