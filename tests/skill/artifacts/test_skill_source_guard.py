"""单 source 独立限流与熔断测试：故障不跨 source 传播。"""

from __future__ import annotations

from typing import Any, cast

import pytest

from ars.domains.skill import (
    SourceCircuitOpen,
    SourceGuard,
    SourceRateLimited,
    SourceState,
)


def _guard(**overrides: object) -> SourceGuard:
    settings: dict[str, Any] = {
        "rate_per_second": 1.0,
        "burst": 2,
        "failure_threshold": 2,
        "open_seconds": 10.0,
    }
    settings.update(overrides)
    return SourceGuard(**settings)


class TestSourceIsolation:
    def test_a_failing_source_does_not_rate_limit_another_source(self) -> None:
        guard = _guard()
        guard.allow("source-a", now=0.0)
        guard.allow("source-a", now=0.0)

        with pytest.raises(SourceRateLimited):
            guard.allow("source-a", now=0.0)

        guard.allow("source-b", now=0.0)

    def test_an_open_circuit_on_one_source_leaves_others_usable(self) -> None:
        guard = _guard()
        guard.record_failure("source-a", now=0.0)
        guard.record_failure("source-a", now=0.0)

        with pytest.raises(SourceCircuitOpen):
            guard.allow("source-a", now=0.0)

        guard.allow("source-b", now=0.0)

    def test_failure_counters_are_tracked_per_source(self) -> None:
        guard = _guard()
        guard.record_failure("source-a", now=0.0)

        assert guard.failures("source-a") == 1
        assert guard.failures("source-b") == 0

    def test_state_is_tracked_per_source(self) -> None:
        guard = _guard()
        guard.record_failure("source-a", now=0.0)
        guard.record_failure("source-a", now=0.0)

        assert guard.state("source-a", now=0.0) == SourceState.OPEN
        assert guard.state("source-b", now=0.0) == SourceState.CLOSED


class TestRateLimit:
    def test_burst_allows_the_configured_number_of_requests(self) -> None:
        guard = _guard(burst=3)

        for _ in range(3):
            guard.allow("source-a", now=0.0)

        with pytest.raises(SourceRateLimited):
            guard.allow("source-a", now=0.0)

    def test_tokens_refill_over_time(self) -> None:
        guard = _guard(rate_per_second=1.0, burst=1)
        guard.allow("source-a", now=0.0)

        with pytest.raises(SourceRateLimited):
            guard.allow("source-a", now=0.0)

        guard.allow("source-a", now=5.0)

    def test_rate_limited_error_identifies_the_source(self) -> None:
        guard = _guard(burst=1)
        guard.allow("source-a", now=0.0)

        with pytest.raises(SourceRateLimited) as caught:
            guard.allow("source-a", now=0.0)

        assert caught.value.source_id == "source-a"
        assert caught.value.code == "source_rate_limited"

    def test_guard_rejects_an_unsafe_source_id(self) -> None:
        with pytest.raises(ValueError):
            _guard().allow("bad id", now=0.0)

    def test_guard_validates_its_configuration(self) -> None:
        with pytest.raises(ValueError):
            _guard(rate_per_second=0)
        with pytest.raises(TypeError):
            _guard(rate_per_second=cast(Any, "fast"))
        with pytest.raises(ValueError):
            _guard(burst=0)
        with pytest.raises(ValueError):
            _guard(failure_threshold=0)
        with pytest.raises(ValueError):
            _guard(open_seconds=0)
        with pytest.raises(TypeError):
            _guard(open_seconds=cast(Any, "short"))


class TestCircuitBreaker:
    def test_circuit_opens_at_the_failure_threshold(self) -> None:
        guard = _guard(failure_threshold=2)
        guard.record_failure("source-a", now=0.0)

        assert guard.state("source-a", now=0.0) == SourceState.CLOSED

        guard.record_failure("source-a", now=0.0)

        assert guard.state("source-a", now=0.0) == SourceState.OPEN

    def test_open_circuit_rejects_requests(self) -> None:
        guard = _guard()
        guard.record_failure("source-a", now=0.0)
        guard.record_failure("source-a", now=0.0)

        with pytest.raises(SourceCircuitOpen) as caught:
            guard.allow("source-a", now=0.0)

        assert caught.value.source_id == "source-a"
        assert caught.value.code == "source_circuit_open"

    def test_circuit_half_opens_after_the_cooldown(self) -> None:
        guard = _guard(open_seconds=10.0)
        guard.record_failure("source-a", now=0.0)
        guard.record_failure("source-a", now=0.0)

        assert guard.state("source-a", now=5.0) == SourceState.OPEN
        assert guard.state("source-a", now=11.0) == SourceState.HALF_OPEN

    def test_half_open_allows_one_probe_request(self) -> None:
        guard = _guard(open_seconds=10.0)
        guard.record_failure("source-a", now=0.0)
        guard.record_failure("source-a", now=0.0)

        guard.allow("source-a", now=11.0)

    def test_success_resets_the_failure_counter(self) -> None:
        guard = _guard()
        guard.record_failure("source-a", now=0.0)
        guard.record_success("source-a", now=0.0)

        assert guard.state("source-a", now=0.0) == SourceState.CLOSED
        assert guard.failures("source-a") == 0

    def test_a_successful_half_open_probe_closes_the_circuit(self) -> None:
        guard = _guard(open_seconds=10.0)
        guard.record_failure("source-a", now=0.0)
        guard.record_failure("source-a", now=0.0)
        guard.allow("source-a", now=11.0)

        guard.record_success("source-a", now=11.0)

        assert guard.state("source-a", now=11.0) == SourceState.CLOSED

    def test_an_open_circuit_is_not_closed_by_a_late_success(self) -> None:
        guard = _guard()
        guard.record_failure("source-a", now=0.0)
        guard.record_failure("source-a", now=0.0)
        guard.record_success("source-a", now=0.0)

        assert guard.state("source-a", now=0.0) == SourceState.OPEN

    def test_guard_rejects_an_unsafe_source_id_in_every_operation(self) -> None:
        guard = _guard()

        with pytest.raises(ValueError):
            guard.record_success("bad id", now=0.0)
        with pytest.raises(ValueError):
            guard.record_failure("bad id", now=0.0)
        with pytest.raises(ValueError):
            guard.state("bad id", now=0.0)
        with pytest.raises(ValueError):
            guard.failures("bad id")
