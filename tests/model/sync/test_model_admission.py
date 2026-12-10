"""admission 单元：熔断、四维限流、并发、token 预算与 Retry-After。"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from model.sync.infra_support import CALLER_A, CALLER_B

from ars.domains.model.domain.errors import RateLimited
from ars.domains.model.infrastructure import (
    AdmissionConfig,
    EndpointCircuitBreaker,
    InMemoryQuotaStore,
    ModelAdmission,
    RateLimitDimension,
    RateLimiter,
    RateLimitRule,
    SystemClock,
)
from ars.domains.model.ports import AdmissionRequest
from ars.kernel.quota import (
    PartitionKey,
    QuotaCommand,
    QuotaConflictError,
    QuotaOutcome,
    QuotaReservation,
    QuotaState,
)

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
COOLDOWN_MS = 10_000
WINDOW_MS = 60_000
WAIT_MS = 50
RETRY_MS = 250
BUDGET = 100
TWO = 2


class TickingClock:
    def __init__(self) -> None:
        self.moment = NOW
        self.elapsed = 0.0

    def now(self) -> datetime:
        return self.moment

    def monotonic(self) -> float:
        return self.elapsed

    def advance(self, seconds: float) -> None:
        self.elapsed += seconds
        self.moment += timedelta(seconds=seconds)


def config(**overrides: Any) -> AdmissionConfig:
    """默认关闭限流，便于单独验证并发与 token 维度。"""
    values: dict[str, Any] = {
        "failure_threshold": 2,
        "cooldown_seconds": 10.0,
        "rate_limits": {},
        "caller_concurrency": 1,
        "endpoint_concurrency": 1,
        "max_waiters": 0,
        "wait_timeout_seconds": 0.05,
        "token_budget": 100,
        "retry_after_ms": 250,
    }
    return AdmissionConfig(**(values | overrides))


def request(**overrides: Any) -> AdmissionRequest:
    values: dict[str, Any] = {
        "scope": CALLER_A,
        "alias": "alias-1",
        "endpoint_id": "endpoint-1",
        "provider_account": "account-1",
        "model_id": "model-1",
        "request_id": "req-1",
        "max_completion_tokens": 10,
        "deadline": None,
    }
    return AdmissionRequest(**(values | overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"failure_threshold": 0},
        {"failure_threshold": True},
        {"cooldown_seconds": 0},
        {"cooldown_seconds": float("inf")},
        {"caller_concurrency": 0},
        {"endpoint_concurrency": 1.5},
        {"max_waiters": -1},
        {"wait_timeout_seconds": 0},
        {"token_budget": 0},
        {"retry_after_ms": 0},
        {"rate_limits": {RateLimitDimension.ALIAS: 5}},
    ],
)
def test_config_rejects_invalid_values(overrides) -> None:
    with pytest.raises((TypeError, ValueError)):
        config(**overrides)


def test_rule_and_token_budget_validation() -> None:
    with pytest.raises(ValueError, match="window_seconds"):
        RateLimitRule(limit=1, window_seconds=0)
    with pytest.raises(ValueError, match="limit"):
        RateLimitRule(limit=True, window_seconds=1)
    admission = ModelAdmission(config())
    with pytest.raises(ValueError, match="tokens"):
        admission._tokens.acquire(CALLER_A, 0)


@pytest.mark.asyncio
async def test_breaker_opens_after_consecutive_sent_failures_and_recovers() -> None:
    clock = TickingClock()
    breaker = EndpointCircuitBreaker(failure_threshold=2, cooldown_seconds=10.0, monotonic=clock)
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") is None
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=False)
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=False)
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=True)
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=True)
    assert breaker.allows(CALLER_A, "endpoint-1") is False
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS
    assert breaker.allows(CALLER_B, "endpoint-1") is True
    assert breaker.allows(CALLER_A, "endpoint-2") is True
    clock.advance(5)
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS // 2
    assert breaker.allows(CALLER_A, "endpoint-1") is False
    clock.advance(5)
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    assert breaker.allows(CALLER_A, "endpoint-1") is False
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS
    await breaker.record_success(CALLER_A, "endpoint-1")
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") is None
    await breaker.record_success(CALLER_A, "unknown")


@pytest.mark.asyncio
async def test_abort_probe_returns_half_open_probe_slot() -> None:
    """探测权被 admission 失败或非 ProviderError 占用后，abort_probe 让下一次 allows 再次放行。"""

    clock = TickingClock()
    admission = ModelAdmission(config(failure_threshold=1), clock=clock)
    await admission.record_failure(CALLER_A, "endpoint-1", sent=True)
    clock.advance(10)
    assert admission.allows(CALLER_A, "endpoint-1") is True
    assert admission.allows(CALLER_A, "endpoint-1") is False
    admission.abort_probe(CALLER_A, "endpoint-1")
    assert admission.allows(CALLER_A, "endpoint-1") is True
    admission.abort_probe(CALLER_A, "endpoint-1")
    admission.abort_probe(CALLER_A, "endpoint-1")
    assert admission.allows(CALLER_A, "endpoint-1") is True
    assert admission.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS
    await admission.record_success(CALLER_A, "endpoint-1")
    assert admission.allows(CALLER_A, "endpoint-1") is True


@pytest.mark.asyncio
async def test_abort_probe_is_a_no_op_outside_half_open() -> None:
    clock = TickingClock()
    breaker = EndpointCircuitBreaker(failure_threshold=2, cooldown_seconds=10.0, monotonic=clock)
    breaker.abort_probe(CALLER_A, "unknown")
    assert breaker.allows(CALLER_A, "unknown") is True
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=True)
    breaker.abort_probe(CALLER_A, "endpoint-1")
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=True)
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS
    breaker.abort_probe(CALLER_A, "endpoint-1")
    assert breaker.allows(CALLER_A, "endpoint-1") is False
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS
    breaker.abort_probe(CALLER_B, "endpoint-1")
    assert breaker.allows(CALLER_B, "endpoint-1") is True


@pytest.mark.asyncio
async def test_breaker_reopens_on_failed_probe_and_keeps_half_open_on_unsent_probe() -> None:
    clock = TickingClock()
    breaker = EndpointCircuitBreaker(failure_threshold=1, cooldown_seconds=10.0, monotonic=clock)
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=True)
    clock.advance(10)
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=False)
    assert breaker.allows(CALLER_A, "endpoint-1") is True
    await breaker.record_failure(CALLER_A, "endpoint-1", sent=True)
    assert breaker.allows(CALLER_A, "endpoint-1") is False
    assert breaker.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS


@pytest.mark.asyncio
async def test_rate_limiter_counts_each_dimension_per_window() -> None:
    clock = TickingClock()
    limiter = RateLimiter(
        {
            RateLimitDimension.CALLER: RateLimitRule(limit=2, window_seconds=60),
            RateLimitDimension.ALIAS: RateLimitRule(limit=1, window_seconds=60),
            RateLimitDimension.PROVIDER_ACCOUNT: RateLimitRule(limit=5, window_seconds=60),
            RateLimitDimension.MODEL: RateLimitRule(limit=5, window_seconds=60),
        },
        clock=clock.now,
    )
    await limiter.admit(request())
    with pytest.raises(RateLimited) as limited:
        await limiter.admit(request(request_id="req-2"))
    assert limited.value.retry_after_ms == WINDOW_MS
    await limiter.admit(request(request_id="req-3", alias="alias-2"))
    with pytest.raises(RateLimited):
        await limiter.admit(request(request_id="req-4", alias="alias-3"))
    await limiter.admit(request(request_id="req-5", scope=CALLER_B))
    clock.advance(61)
    await limiter.admit(request(request_id="req-6"))
    await RateLimiter({}, clock=clock.now).admit(request())


@pytest.mark.asyncio
async def test_caller_and_endpoint_concurrency_limit_and_release() -> None:
    admission = ModelAdmission(config(caller_concurrency=2, endpoint_concurrency=1))
    partition = PartitionKey(CALLER_A.tenant_id, CALLER_A.caller_id, "model")
    first = await admission.admit(request())
    second = await admission.admit(request(request_id="req-2", endpoint_id="endpoint-2"))
    with pytest.raises(RateLimited) as limited:
        await admission.admit(request(request_id="req-3"))
    assert limited.value.retry_after_ms == WAIT_MS
    await first.release()
    await first.release()
    assert admission._caller_bulkhead.stats(partition).in_flight == 1
    await second.release()
    third = await admission.admit(request(request_id="req-4"))
    await third.release()
    assert admission._caller_bulkhead.stats(partition).in_flight == 0


@pytest.mark.asyncio
async def test_waiter_times_out_with_retry_after() -> None:
    admission = ModelAdmission(config(max_waiters=1))
    lease = await admission.admit(request())
    with pytest.raises(RateLimited) as limited:
        await admission.admit(request(request_id="req-2"))
    assert limited.value.retry_after_ms == RETRY_MS
    await lease.release()


@pytest.mark.asyncio
async def test_deadline_already_passed_is_rejected() -> None:
    admission = ModelAdmission(config())
    with pytest.raises(RateLimited) as limited:
        await admission.admit(request(deadline=-1.0))
    assert limited.value.retry_after_ms == 1


@pytest.mark.asyncio
async def test_token_budget_releases_earlier_leases_on_rejection() -> None:
    admission = ModelAdmission(config(caller_concurrency=4, endpoint_concurrency=4))
    partition = PartitionKey(CALLER_A.tenant_id, CALLER_A.caller_id, "model")
    lease = await admission.admit(request(max_completion_tokens=60))
    with pytest.raises(RateLimited) as limited:
        await admission.admit(request(request_id="req-2", max_completion_tokens=50))
    assert limited.value.retry_after_ms == RETRY_MS
    assert admission._caller_bulkhead.stats(partition).in_flight == 1
    with pytest.raises(RateLimited):
        await admission.admit(request(request_id="req-3", max_completion_tokens=101))
    await lease.release()
    await admission.admit(request(request_id="req-4", max_completion_tokens=100))
    assert admission._tokens.reserved(CALLER_A) == BUDGET


@pytest.mark.asyncio
async def test_concurrent_admissions_serialize_on_single_slot() -> None:
    admission = ModelAdmission(
        config(caller_concurrency=1, max_waiters=5, wait_timeout_seconds=1.0)
    )

    async def run(index: int) -> None:
        lease = await admission.admit(request(request_id=f"req-{index}"))
        await asyncio.sleep(0.01)
        await lease.release()

    await asyncio.gather(*(run(index) for index in range(4)))
    partition = PartitionKey(CALLER_A.tenant_id, CALLER_A.caller_id, "model")
    assert admission._caller_bulkhead.stats(partition).in_flight == 0


@pytest.mark.asyncio
async def test_default_clock_and_circuit_delegates() -> None:
    admission = ModelAdmission(config())
    assert isinstance(admission.clock, SystemClock)
    assert admission.clock.monotonic() <= admission.clock.monotonic()
    assert admission.clock.now().tzinfo is not None
    assert admission.allows(CALLER_A, "endpoint-1") is True
    assert admission.retry_after_ms(CALLER_A, "endpoint-1") is None
    await admission.record_failure(CALLER_A, "endpoint-1", sent=True)
    await admission.record_failure(CALLER_A, "endpoint-1", sent=True)
    assert admission.allows(CALLER_A, "endpoint-1") is False
    assert admission.retry_after_ms(CALLER_A, "endpoint-1") == COOLDOWN_MS
    await admission.record_success(CALLER_A, "endpoint-1")
    assert admission.allows(CALLER_A, "endpoint-1") is True


@pytest.mark.asyncio
async def test_in_memory_quota_store_semantics() -> None:
    clock = TickingClock()
    store = InMemoryQuotaStore(clock=clock.now)
    partition = PartitionKey("tenant-1", "caller-a", "model")

    def command(*, units: int = 1, window: int = 60) -> QuotaCommand:
        return QuotaCommand(partition, uuid4(), units, 2, window, 30)

    first_command = command()
    first = await store.reserve(first_command)
    assert first is not None and first.state is QuotaState.RESERVED
    assert await store.reserve(first_command) == first
    settled = await store.settle(first, QuotaOutcome.SUCCEEDED)
    assert settled.state is QuotaState.COMMITTED
    assert (await store.settle(first, QuotaOutcome.SUCCEEDED)).outcome is QuotaOutcome.SUCCEEDED
    with pytest.raises(QuotaConflictError):
        await store.settle(first, QuotaOutcome.FAILED)
    with pytest.raises(QuotaConflictError):
        await store.release(first)
    with pytest.raises(QuotaConflictError):
        await store.reserve(QuotaCommand(partition, first_command.request_id, 2, 2, 60, 30))
    with pytest.raises(QuotaConflictError):
        await store.reserve(command(window=30))
    with pytest.raises(QuotaConflictError):
        await store.reserve(QuotaCommand(partition, first_command.request_id, 1, 2, 60, 30))
    second = await store.reserve(command())
    assert second is not None
    assert await store.reserve(command()) is None
    released = await store.release(second)
    assert released.state is QuotaState.RELEASED
    third = await store.reserve(command())
    assert third is not None
    with pytest.raises(QuotaConflictError):
        await store.settle(released, QuotaOutcome.SUCCEEDED)
    clock.advance(31)
    expired = await store.settle(third, QuotaOutcome.SUCCEEDED)
    assert expired.state is QuotaState.OUTCOME_UNKNOWN
    assert expired.outcome is QuotaOutcome.OUTCOME_UNKNOWN
    with pytest.raises(QuotaConflictError):
        await store.release(expired)
    unknown = QuotaReservation(partition, uuid4(), 1, QuotaState.RESERVED, NOW)
    with pytest.raises(QuotaConflictError):
        await store.settle(unknown, QuotaOutcome.SUCCEEDED)
    other = QuotaCommand(PartitionKey("tenant-1", "caller-b", "model"), uuid4(), 1, 2, 60, 30)
    assert await store.reserve(other) is not None
    clock.advance(120)
    assert await store.reserve(command()) is not None
    assert len(store._entries) == 1
