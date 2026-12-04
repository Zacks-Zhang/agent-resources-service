from __future__ import annotations

import asyncio

import httpx
import pytest

from ars.plugin_runtime.egress_policy import EgressError, PoolKey, PoolLimits
from ars.plugin_runtime.egress_policy import pool as pool_module
from ars.plugin_runtime.egress_policy.pool import IsolatedHttpPool, _client

_SECOND_LOCK_ENTRY = 2


def factory(created: list[httpx.AsyncClient]):
    def make(key: PoolKey, limits: PoolLimits) -> httpx.AsyncClient:
        del key, limits
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(200))
        )
        created.append(client)
        return client

    return make


@pytest.mark.asyncio
async def test_partitions_capacity_timeout_and_release() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(
        PoolLimits(max_connections=1, max_keepalive_connections=0, acquire_timeout_seconds=0.01),
        client_factory=factory(created),
    )
    a = PoolKey("mcp", "provider", "caller-a", "api.example.test")
    b = PoolKey("mcp", "provider", "caller-b", "api.example.test")
    lease = await subject.acquire(a)
    assert subject.stats(a).in_flight == 1
    waiter = asyncio.create_task(subject.acquire(a))
    await asyncio.sleep(0)
    assert subject.stats(a).waiters == 1
    with pytest.raises(EgressError, match="unavailable"):
        await waiter
    other = await subject.acquire(b)
    assert created[0] is not created[1]
    await lease.report_success()
    await lease.release()
    await lease.release()
    await other.release()
    await other.report_failure()
    await other.report_success()
    retry = await subject.acquire(a)
    await retry.release()
    await subject.close()
    await subject.close()
    assert all(client.is_closed for client in created)
    with pytest.raises(EgressError, match="unavailable"):
        await subject.acquire(a)


@pytest.mark.asyncio
async def test_partition_key_includes_requested_host() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(client_factory=factory(created))
    first = PoolKey("mcp", "provider", "caller", "api.example.test")
    second = PoolKey("mcp", "provider", "caller", "other.example.test")

    first_lease = await subject.acquire(first)
    second_lease = await subject.acquire(second)
    assert first_lease.client is not second_lease.client
    await first_lease.release()
    await second_lease.release()
    await subject.close()


@pytest.mark.asyncio
async def test_fault_is_isolated_and_expires() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(
        PoolLimits(fault_cooldown_seconds=0.01),
        client_factory=factory(created),
    )
    a = PoolKey("mcp", "provider", "caller-a", "api.example.test")
    b = PoolKey("mcp", "provider", "caller-b", "api.example.test")
    lease = await subject.acquire(a)
    await lease.report_failure()
    assert subject.stats(a).faulted
    assert not subject.stats(b).faulted
    with pytest.raises(EgressError):
        await subject.acquire(a)
    other = await subject.acquire(b)
    await other.release()
    await lease.release()
    await asyncio.sleep(0.02)
    assert not subject.stats(a).faulted
    fresh = await subject.acquire(a)
    await fresh.release()
    await subject.close()


@pytest.mark.asyncio
async def test_close_waits_for_active_lease_and_unknown_key_is_noop() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(client_factory=factory(created))
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    unknown = PoolKey("mcp", "provider", "unknown", "api.example.test")
    await subject.close_pool(unknown)
    lease = await subject.acquire(key)
    closing = asyncio.create_task(subject.close())
    await asyncio.sleep(0)
    assert not closing.done()
    await lease.release()
    await closing


@pytest.mark.asyncio
async def test_close_does_not_hang_for_state_without_active_lease() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(client_factory=factory(created))
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    subject._state(key)

    await asyncio.wait_for(subject.close_pool(key), 0.1)
    assert key not in subject._states
    assert created[0].is_closed


@pytest.mark.asyncio
async def test_close_only_removes_the_state_instance_it_started_with() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(client_factory=factory(created))
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    old_state = subject._state(key)
    old_state.drain.set()
    replacement: list[httpx.AsyncClient] = []

    class ReplaceBeforeFinalLock(asyncio.Lock):
        def __init__(self) -> None:
            super().__init__()
            self.entries = 0

        async def __aenter__(self) -> None:
            self.entries += 1
            if self.entries == _SECOND_LOCK_ENTRY:
                subject._states.pop(key)
                replacement.append(subject._state(key).client)
            await super().__aenter__()

    subject._lock = ReplaceBeforeFinalLock()
    await subject.close_pool(key)

    assert subject._states[key].client is replacement[0]
    assert old_state.client.is_closed
    assert not replacement[0].is_closed
    await subject.close_pool(key)


@pytest.mark.asyncio
async def test_cancelled_waiter_releases_capacity_counter() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(
        PoolLimits(max_connections=1, max_keepalive_connections=0),
        client_factory=factory(created),
    )
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    lease = await subject.acquire(key)
    waiter = asyncio.create_task(subject.acquire(key))
    await asyncio.sleep(0)
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    assert subject.stats(key).waiters == 0
    await lease.release()
    await subject.close_pool(key)
    await subject.close()


@pytest.mark.asyncio
async def test_cancellation_after_semaphore_acquire_releases_permit_and_waiter() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(
        PoolLimits(max_connections=1, max_keepalive_connections=0),
        client_factory=factory(created),
    )
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    lease = await subject.acquire(key)
    state = subject._states[key]

    class CancelAfterPermitLock(asyncio.Lock):
        def __init__(self) -> None:
            super().__init__()
            self.entries = 0

        async def __aenter__(self) -> None:
            self.entries += 1
            if self.entries == _SECOND_LOCK_ENTRY:
                raise asyncio.CancelledError
            await super().__aenter__()

    subject._lock = CancelAfterPermitLock()
    waiter = asyncio.create_task(subject.acquire(key))
    while subject.stats(key).waiters != 1:
        await asyncio.sleep(0)
    state.semaphore.release()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    assert subject.stats(key).waiters == 0
    assert state.semaphore._value == 1
    await lease.release()
    await subject.close()


@pytest.mark.asyncio
async def test_default_client_context_two_leases_and_unknown_observations() -> None:
    subject = IsolatedHttpPool(
        PoolLimits(max_connections=2, max_keepalive_connections=1),
    )
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    unknown = PoolKey("mcp", "provider", "unknown", "api.example.test")
    await subject.report_failure(unknown)
    await subject.report_success(unknown)
    assert subject.stats(unknown).in_flight == 0
    first = await subject.acquire(key)
    assert first.client.headers["accept-encoding"] == "gzip"
    second = await subject.acquire(key)
    async with first:
        pass
    assert not subject.stats(key).faulted
    await second.release()
    await subject.close_pool(key)
    await subject.close()


@pytest.mark.asyncio
async def test_default_client_discards_upstream_cookies() -> None:
    client = _client(
        PoolKey("mcp", "provider", "caller", "api.example.test"),
        PoolLimits(max_connections=1, max_keepalive_connections=0),
    )
    request = httpx.Request("GET", "https://8.8.8.8/v1")
    response = httpx.Response(
        200,
        headers={"set-cookie": "session=must-not-persist"},
        request=request,
    )
    client.cookies.extract_cookies(response)
    assert list(client.cookies.jar) == []
    await client.aclose()


@pytest.mark.asyncio
async def test_timeout_after_permit_transfer_releases_permit(monkeypatch) -> None:
    subject = IsolatedHttpPool()
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    state = subject._state(key)
    initial_permits = state.semaphore._value

    class RaisingTimeout:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            del exc_type, exc, tb
            raise TimeoutError

    monkeypatch.setattr(pool_module.asyncio, "timeout", lambda seconds: RaisingTimeout())
    with pytest.raises(EgressError):
        await subject.acquire(key)

    assert state.semaphore._value == initial_permits
    assert state.waiters == 0
    await subject.close()


@pytest.mark.asyncio
async def test_close_all_and_close_pool_race_observe_removed_state() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(client_factory=factory(created))
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    lease = await subject.acquire(key)
    closing_pool = asyncio.create_task(subject.close_pool(key))
    closing_all = asyncio.create_task(subject.close())
    while not subject._states[key].closing:
        await asyncio.sleep(0)
    with pytest.raises(EgressError):
        await subject.acquire(key)
    await lease.release()
    await asyncio.gather(closing_pool, closing_all)


@pytest.mark.asyncio
async def test_closing_partition_rejects_new_leases() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(client_factory=factory(created))
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    lease = await subject.acquire(key)
    closing = asyncio.create_task(subject.close_pool(key))
    while not subject._states[key].closing:
        await asyncio.sleep(0)
    with pytest.raises(EgressError):
        await subject.acquire(key)
    await lease.release()
    await closing


@pytest.mark.asyncio
async def test_partition_count_is_bounded_and_freed_by_close() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(
        PoolLimits(max_partitions=1),
        client_factory=factory(created),
    )
    first = PoolKey("mcp", "provider", "caller-a", "api.example.test")
    second = PoolKey("mcp", "provider", "caller-b", "api.example.test")
    lease = await subject.acquire(first)
    with pytest.raises(EgressError):
        await subject.acquire(second)
    await lease.release()
    await subject.close_pool(first)
    replacement = await subject.acquire(second)
    await replacement.release()
    await subject.close()


@pytest.mark.asyncio
async def test_queued_waiter_loses_to_close_without_state_key_error() -> None:
    created: list[httpx.AsyncClient] = []
    subject = IsolatedHttpPool(
        PoolLimits(max_connections=1, max_keepalive_connections=0),
        client_factory=factory(created),
    )
    key = PoolKey("mcp", "provider", "caller", "api.example.test")
    active = await subject.acquire(key)
    waiter = asyncio.create_task(subject.acquire(key))
    while subject.stats(key).waiters != 1:
        await asyncio.sleep(0)
    closing = asyncio.create_task(subject.close_pool(key))
    while not subject._states[key].closing:
        await asyncio.sleep(0)
    await active.release()
    with pytest.raises(EgressError):
        await waiter
    await closing
