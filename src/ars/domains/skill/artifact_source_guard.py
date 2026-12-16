"""单个 source 的独立限流与熔断。

每个 source 有独立的令牌桶与熔断状态：一个 source 被限流或熔断不影响其它
source，同一 source 的失败也不影响其它 Skill 的解析。
"""

from __future__ import annotations

from dataclasses import dataclass

from .artifact_scope import ensure_bounded, ensure_identifier, ensure_positive

__all__ = [
    "SourceCircuitOpen",
    "SourceGuard",
    "SourceRateLimited",
    "SourceState",
]


class SourceRateLimited(Exception):
    """该 source 的独立限流已触发。"""

    code = "source_rate_limited"

    def __init__(self, source_id: str) -> None:
        self.source_id = source_id
        super().__init__(f"source {source_id} is rate limited")


class SourceCircuitOpen(Exception):
    """该 source 的独立熔断已打开。"""

    code = "source_circuit_open"

    def __init__(self, source_id: str) -> None:
        self.source_id = source_id
        super().__init__(f"source {source_id} circuit is open")


class SourceState:
    """熔断器状态。"""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(slots=True)
class _SourceBucket:
    """单个 source 的令牌桶与熔断计数。"""

    tokens: float
    last_refill: float
    consecutive_failures: int = 0
    open_until: float = 0.0
    state: str = SourceState.CLOSED


class SourceGuard:
    """按 source 维度隔离的限流与熔断守卫。

    守卫只做准入判定，不发起任何网络调用；失败的记账由调用方显式提交。
    """

    def __init__(
        self,
        *,
        rate_per_second: float = 1.0,
        burst: int = 5,
        failure_threshold: int = 3,
        open_seconds: float = 30.0,
    ) -> None:
        if isinstance(rate_per_second, bool) or not isinstance(rate_per_second, (int, float)):
            raise TypeError("rate_per_second must be numeric")
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be positive")
        ensure_bounded(burst, "burst", minimum=1, maximum=10_000)
        ensure_positive(failure_threshold, "failure_threshold")
        if isinstance(open_seconds, bool) or not isinstance(open_seconds, (int, float)):
            raise TypeError("open_seconds must be numeric")
        if open_seconds <= 0:
            raise ValueError("open_seconds must be positive")
        self._rate = float(rate_per_second)
        self._burst = burst
        self._threshold = failure_threshold
        self._open_seconds = float(open_seconds)
        self._buckets: dict[str, _SourceBucket] = {}

    def _bucket(self, source_id: str, now: float) -> _SourceBucket:
        bucket = self._buckets.get(source_id)
        if bucket is None:
            bucket = _SourceBucket(tokens=float(self._burst), last_refill=now)
            self._buckets[source_id] = bucket
        return bucket

    def _refill(self, bucket: _SourceBucket, now: float) -> None:
        elapsed = max(0.0, now - bucket.last_refill)
        bucket.last_refill = now
        bucket.tokens = min(float(self._burst), bucket.tokens + elapsed * self._rate)

    def allow(self, source_id: str, *, now: float) -> None:
        """判定该 source 当前是否准入；不通过时抛出对应异常。"""

        ensure_identifier(source_id, "source_id")
        bucket = self._bucket(source_id, now)
        if bucket.state == SourceState.OPEN:
            if now < bucket.open_until:
                raise SourceCircuitOpen(source_id)
            bucket.state = SourceState.HALF_OPEN
        self._refill(bucket, now)
        if bucket.tokens < 1.0:
            raise SourceRateLimited(source_id)
        bucket.tokens -= 1.0

    def record_success(self, source_id: str, *, now: float) -> None:
        """记账成功：清零连续失败并闭合熔断。"""

        ensure_identifier(source_id, "source_id")
        bucket = self._bucket(source_id, now)
        bucket.consecutive_failures = 0
        if bucket.state != SourceState.OPEN:
            bucket.state = SourceState.CLOSED

    def record_failure(self, source_id: str, *, now: float) -> None:
        """记账失败：连续失败达阈值时打开该 source 的熔断。"""

        ensure_identifier(source_id, "source_id")
        bucket = self._bucket(source_id, now)
        bucket.consecutive_failures += 1
        if bucket.consecutive_failures >= self._threshold:
            bucket.state = SourceState.OPEN
            bucket.open_until = now + self._open_seconds

    def state(self, source_id: str, *, now: float) -> str:
        """返回该 source 的熔断状态；冷却结束后视为半开。"""

        ensure_identifier(source_id, "source_id")
        bucket = self._bucket(source_id, now)
        if bucket.state == SourceState.OPEN and now >= bucket.open_until:
            return SourceState.HALF_OPEN
        return bucket.state

    def failures(self, source_id: str) -> int:
        """返回该 source 的连续失败计数。"""

        ensure_identifier(source_id, "source_id")
        bucket = self._buckets.get(source_id)
        return 0 if bucket is None else bucket.consecutive_failures
