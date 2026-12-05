"""模型调用 admission：按 endpoint 熔断、四维限流、caller/endpoint 并发与 caller token 预算。

全部状态在进程内；多实例部署时各实例独立计数（UNCOVERED）。任一维度超限抛
RateLimited(retry_after_ms)，admit 成功后必须 release。
"""

from __future__ import annotations

import math
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum, auto

from ars.domains.model.domain.errors import RateLimited
from ars.domains.model.domain.scope import CallerScope
from ars.domains.model.ports import AdmissionLease, AdmissionRequest, Clock
from ars.kernel.quota import (
    BackpressureError,
    BulkheadConfig,
    PartitionBulkhead,
    PartitionKey,
    PartitionLease,
)

from .rate_limit import RateLimitDimension, RateLimiter, RateLimitRule


def _positive(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


def _finite_positive(value: object, name: str) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a finite positive number")


@dataclass(frozen=True, slots=True, kw_only=True)
class AdmissionConfig:
    failure_threshold: int
    cooldown_seconds: float
    rate_limits: Mapping[RateLimitDimension, RateLimitRule]
    caller_concurrency: int
    endpoint_concurrency: int
    max_waiters: int
    wait_timeout_seconds: float
    token_budget: int
    retry_after_ms: int

    def __post_init__(self) -> None:
        _positive(self.failure_threshold, "failure_threshold")
        _finite_positive(self.cooldown_seconds, "cooldown_seconds")
        _positive(self.caller_concurrency, "caller_concurrency")
        _positive(self.endpoint_concurrency, "endpoint_concurrency")
        if (
            isinstance(self.max_waiters, bool)
            or not isinstance(self.max_waiters, int)
            or self.max_waiters < 0
        ):
            raise ValueError("max_waiters must be a non-negative integer")
        _finite_positive(self.wait_timeout_seconds, "wait_timeout_seconds")
        _positive(self.token_budget, "token_budget")
        _positive(self.retry_after_ms, "retry_after_ms")
        if not isinstance(self.rate_limits, Mapping) or not all(
            isinstance(rule, RateLimitRule) for rule in self.rate_limits.values()
        ):
            raise TypeError("rate_limits must map RateLimitDimension to RateLimitRule")


class _CircuitState(StrEnum):
    CLOSED = auto()
    OPEN = auto()
    HALF_OPEN = auto()


@dataclass
class _BreakerEntry:
    state: _CircuitState = _CircuitState.CLOSED
    failures: int = 0
    open_until: float = 0.0
    probe_in_flight: bool = False


class EndpointCircuitBreaker:
    """连续 sent 失败达到阈值即 open；cooldown 结束后放行一次半开探测，探测成功才关闭。"""

    def __init__(
        self, *, failure_threshold: int, cooldown_seconds: float, monotonic: Clock
    ) -> None:
        _positive(failure_threshold, "failure_threshold")
        _finite_positive(cooldown_seconds, "cooldown_seconds")
        self._threshold = failure_threshold
        self._cooldown = cooldown_seconds
        self._monotonic = monotonic
        self._entries: dict[tuple[str, str, str], _BreakerEntry] = {}

    def allows(self, scope: CallerScope, endpoint_id: str) -> bool:
        entry = self._entries.get(_key(scope, endpoint_id))
        if entry is None or entry.state is _CircuitState.CLOSED:
            return True
        if entry.state is _CircuitState.OPEN:
            if self._monotonic.monotonic() < entry.open_until:
                return False
            entry.state = _CircuitState.HALF_OPEN
            entry.probe_in_flight = False
        if entry.probe_in_flight:
            return False
        entry.probe_in_flight = True
        return True

    def retry_after_ms(self, scope: CallerScope, endpoint_id: str) -> int | None:
        entry = self._entries.get(_key(scope, endpoint_id))
        if entry is None or entry.state is _CircuitState.CLOSED:
            return None
        if entry.state is _CircuitState.HALF_OPEN:
            # 半开期间其余请求应等待探测结果，按完整 cooldown 提示。
            return max(1, math.ceil(self._cooldown * 1000))
        remaining = entry.open_until - self._monotonic.monotonic()
        return max(1, math.ceil(max(remaining, 0.0) * 1000))

    async def record_success(self, scope: CallerScope, endpoint_id: str) -> None:
        entry = self._entries.get(_key(scope, endpoint_id))
        if entry is not None:
            entry.state = _CircuitState.CLOSED
            entry.failures = 0
            entry.probe_in_flight = False

    async def record_failure(self, scope: CallerScope, endpoint_id: str, *, sent: bool) -> None:
        entry = self._entries.setdefault(_key(scope, endpoint_id), _BreakerEntry())
        if not sent:
            entry.probe_in_flight = False
            return
        if entry.state is _CircuitState.HALF_OPEN:
            self._open(entry)
            return
        entry.failures += 1
        if entry.failures >= self._threshold:
            self._open(entry)

    def _open(self, entry: _BreakerEntry) -> None:
        entry.state = _CircuitState.OPEN
        entry.open_until = self._monotonic.monotonic() + self._cooldown
        entry.probe_in_flight = False

    def abort_probe(self, scope: CallerScope, endpoint_id: str) -> None:
        """探测请求未触达上游时归还半开探测权；CLOSED/OPEN 状态下不做任何事。"""

        entry = self._entries.get(_key(scope, endpoint_id))
        if entry is not None and entry.state is _CircuitState.HALF_OPEN:
            entry.probe_in_flight = False


def _key(scope: CallerScope, endpoint_id: str) -> tuple[str, str, str]:
    return (scope.tenant_id, scope.caller_id, endpoint_id)


class TokenBudget:
    """每 caller 同时保留的 max_completion_tokens 之和不超过预算。"""

    def __init__(self, *, budget: int, retry_after_ms: int) -> None:
        _positive(budget, "budget")
        _positive(retry_after_ms, "retry_after_ms")
        self._budget = budget
        self._retry_after_ms = retry_after_ms
        self._reserved: dict[tuple[str, str], int] = {}

    def acquire(self, scope: CallerScope, tokens: int) -> _TokenLease:
        _positive(tokens, "tokens")
        key = scope.key
        reserved = self._reserved.get(key, 0)
        if reserved + tokens > self._budget:
            raise RateLimited(retry_after_ms=self._retry_after_ms)
        self._reserved[key] = reserved + tokens
        return _TokenLease(self, key, tokens)

    def _release(self, key: tuple[str, str], tokens: int) -> None:
        remaining = self._reserved[key] - tokens
        if remaining:
            self._reserved[key] = remaining
        else:
            del self._reserved[key]

    def reserved(self, scope: CallerScope) -> int:
        return self._reserved.get(scope.key, 0)


class _TokenLease:
    def __init__(self, budget: TokenBudget, key: tuple[str, str], tokens: int) -> None:
        self._budget = budget
        self._key = key
        self._tokens = tokens
        self._released = False

    def release(self) -> None:
        if not self._released:
            self._released = True
            self._budget._release(self._key, self._tokens)


class _AdmissionLease:
    def __init__(self, partitions: tuple[PartitionLease, ...], tokens: _TokenLease) -> None:
        self._partitions = partitions
        self._tokens = tokens

    async def release(self) -> None:
        for lease in self._partitions:
            lease.release()
        self._tokens.release()


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)

    def monotonic(self) -> float:
        return time.monotonic()


class ModelAdmission:
    """AdmissionPort 与 CircuitPort 的进程内实现；顺序为限流→caller 并发→endpoint 并发→token。"""

    def __init__(self, config: AdmissionConfig, *, clock: Clock | None = None) -> None:
        self.config = config
        self.clock: Clock = SystemClock() if clock is None else clock
        self.breaker = EndpointCircuitBreaker(
            failure_threshold=self.config.failure_threshold,
            cooldown_seconds=self.config.cooldown_seconds,
            monotonic=self.clock,
        )
        self.rate_limiter = RateLimiter(self.config.rate_limits, clock=self.clock.now)
        bulkhead = BulkheadConfig(
            max_concurrency=self.config.caller_concurrency,
            max_waiters=self.config.max_waiters,
            wait_timeout_seconds=self.config.wait_timeout_seconds,
        )
        self._caller_bulkhead = PartitionBulkhead(bulkhead)
        self._endpoint_bulkheads: dict[tuple[str, str, str], PartitionBulkhead] = {}
        self._tokens = TokenBudget(
            budget=self.config.token_budget, retry_after_ms=self.config.retry_after_ms
        )

    def allows(self, scope: CallerScope, endpoint_id: str) -> bool:
        return self.breaker.allows(scope, endpoint_id)

    def retry_after_ms(self, scope: CallerScope, endpoint_id: str) -> int | None:
        return self.breaker.retry_after_ms(scope, endpoint_id)

    async def record_success(self, scope: CallerScope, endpoint_id: str) -> None:
        await self.breaker.record_success(scope, endpoint_id)

    async def record_failure(self, scope: CallerScope, endpoint_id: str, *, sent: bool) -> None:
        await self.breaker.record_failure(scope, endpoint_id, sent=sent)

    def abort_probe(self, scope: CallerScope, endpoint_id: str) -> None:
        self.breaker.abort_probe(scope, endpoint_id)

    async def admit(self, request: AdmissionRequest) -> AdmissionLease:
        await self.rate_limiter.admit(request)
        partition = PartitionKey(request.scope.tenant_id, request.scope.caller_id, "model")
        acquired: list[PartitionLease] = []
        try:
            acquired.append(await self._enter(self._caller_bulkhead, partition, request.deadline))
            acquired.append(
                await self._enter(self._endpoint_bulkhead(request), partition, request.deadline)
            )
            tokens = self._tokens.acquire(request.scope, request.max_completion_tokens)
        except BaseException:
            self._release_all(acquired)
            raise
        return _AdmissionLease(tuple(acquired), tokens)

    @staticmethod
    def _release_all(leases: list[PartitionLease]) -> None:
        for lease in reversed(leases):
            lease.release()

    async def _enter(
        self, bulkhead: PartitionBulkhead, partition: PartitionKey, deadline: float | None
    ) -> PartitionLease:
        try:
            return await bulkhead.enter(partition, deadline=deadline)
        except BackpressureError as error:
            retry_after = error.retry_after_seconds
            hint = (
                self.config.retry_after_ms
                if retry_after is None
                else max(1, math.ceil(retry_after * 1000))
            )
            raise RateLimited(retry_after_ms=hint) from None

    def _endpoint_bulkhead(self, request: AdmissionRequest) -> PartitionBulkhead:
        key = _key(request.scope, request.endpoint_id)
        bulkhead = self._endpoint_bulkheads.get(key)
        if bulkhead is None:
            bulkhead = PartitionBulkhead(
                BulkheadConfig(
                    max_concurrency=self.config.endpoint_concurrency,
                    max_waiters=self.config.max_waiters,
                    wait_timeout_seconds=self.config.wait_timeout_seconds,
                )
            )
            self._endpoint_bulkheads[key] = bulkhead
        return bulkhead
