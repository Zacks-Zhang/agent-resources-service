from __future__ import annotations

from dataclasses import dataclass, fields
from enum import StrEnum
from typing import cast

from .artifact_scope import CallerScope, ensure_bounded, ensure_identifier

MAX_INTEGER = (1 << 63) - 1
_SCALE = 1000

# fmt: off
__all__ = ["ArtifactSourceGuard", "SourceCircuitState", "SourceDecision", "SourceDenialReason",
    "SourceGuardPolicy", "SourceOutcome", "SourcePermit"]
# fmt: on


class SourceCircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class SourceOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


class SourceDenialReason(StrEnum):
    RATE_LIMITED = "rate_limited"
    CIRCUIT_OPEN = "circuit_open"
    PROBE_IN_FLIGHT = "probe_in_flight"


def _caller(value: object) -> None:
    if not isinstance(value, CallerScope):
        raise TypeError("caller must be a CallerScope")


def _bounded(value: int, minimum: int = 0) -> None:
    ensure_bounded(value, "value", minimum=minimum, maximum=MAX_INTEGER)


def _time(now_ms: int, floor_ms: int) -> None:
    _bounded(now_ms)
    if now_ms < floor_ms:
        raise ValueError("now_ms must not move backwards")


def _next_generation(value: int) -> int:
    _bounded(value + 1)
    return value + 1


def _deny(
    guard: ArtifactSourceGuard, reason: SourceDenialReason, retry_after_ms: int | None = None
) -> SourceDecision:
    return SourceDecision(guard, denial=reason, retry_after_ms=retry_after_ms)


@dataclass(frozen=True, slots=True)
class SourceGuardPolicy:
    burst: int
    refill_per_second: int
    failure_threshold: int
    open_ms: int

    def __post_init__(self) -> None:
        for value in (self.burst, self.refill_per_second, self.failure_threshold, self.open_ms):
            _bounded(value, 1)


@dataclass(frozen=True, slots=True)
class SourcePermit:
    caller: CallerScope
    source_id: str
    generation: int
    issued_at_ms: int

    def __post_init__(self) -> None:
        _caller(self.caller)
        ensure_identifier(self.source_id, "source_id")
        _bounded(self.generation)
        _bounded(self.issued_at_ms)


@dataclass(frozen=True, slots=True)
class SourceDecision:
    next_guard: ArtifactSourceGuard
    permit: SourcePermit | None = None
    denial: SourceDenialReason | None = None
    retry_after_ms: int | None = None

    def __post_init__(self) -> None:
        if (self.permit is None) == (self.denial is None):
            raise ValueError("decision must contain exactly one of permit or denial")
        if self.retry_after_ms is not None:
            _bounded(self.retry_after_ms, 1)


@dataclass(frozen=True, slots=True, init=False)
class ArtifactSourceGuard:
    caller: CallerScope
    source_id: str
    policy: SourceGuardPolicy
    now_ms: int
    tokens_milli: int
    circuit_state: SourceCircuitState
    consecutive_failures: int
    opened_at_ms: int | None
    generation: int
    outstanding: tuple[SourcePermit, ...]

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("ArtifactSourceGuard must be created with open()")

    @classmethod
    def _make(cls, **values: object) -> ArtifactSourceGuard:
        instance = object.__new__(cls)
        for name, value in values.items():
            object.__setattr__(instance, name, value)
        return instance

    def _copy(self, **changes: object) -> ArtifactSourceGuard:
        values = {field.name: getattr(self, field.name) for field in fields(self)}
        values.update(changes)
        return self._make(**values)

    @classmethod
    def open(
        cls, caller: CallerScope, source_id: str, policy: SourceGuardPolicy, now_ms: int = 0
    ) -> ArtifactSourceGuard:
        _caller(caller)
        ensure_identifier(source_id, "source_id")
        if not isinstance(policy, SourceGuardPolicy):
            raise TypeError("policy must be a SourceGuardPolicy")
        _time(now_ms, 0)
        return cls._make(
            caller=caller,
            source_id=source_id,
            policy=policy,
            now_ms=now_ms,
            tokens_milli=policy.burst * _SCALE,
            circuit_state=SourceCircuitState.CLOSED,
            consecutive_failures=0,
            opened_at_ms=None,
            generation=0,
            outstanding=(),
        )

    def _advance(self, now_ms: int) -> ArtifactSourceGuard:
        refilled = self.tokens_milli + (now_ms - self.now_ms) * self.policy.refill_per_second
        return self._copy(now_ms=now_ms, tokens_milli=min(self.policy.burst * _SCALE, refilled))

    def _trip(self, now_ms: int, failures: int) -> ArtifactSourceGuard:
        return self._copy(
            circuit_state=SourceCircuitState.OPEN,
            consecutive_failures=failures,
            opened_at_ms=now_ms,
            generation=_next_generation(self.generation),
            outstanding=(),
        )

    def acquire(self, now_ms: int) -> SourceDecision:
        _time(now_ms, self.now_ms)
        next_guard = self._advance(now_ms)
        if next_guard.circuit_state is SourceCircuitState.OPEN:
            open_until_ms = cast(int, next_guard.opened_at_ms) + self.policy.open_ms
            if now_ms < open_until_ms:
                return _deny(
                    next_guard,
                    SourceDenialReason.CIRCUIT_OPEN,
                    open_until_ms - now_ms,
                )
            next_guard = next_guard._copy(
                circuit_state=SourceCircuitState.HALF_OPEN,
                opened_at_ms=None,
                generation=_next_generation(next_guard.generation),
                outstanding=(),
            )
        if next_guard.circuit_state is SourceCircuitState.HALF_OPEN and next_guard.outstanding:
            return _deny(next_guard, SourceDenialReason.PROBE_IN_FLIGHT)
        if next_guard.tokens_milli < _SCALE:
            deficit = _SCALE - next_guard.tokens_milli
            rate = next_guard.policy.refill_per_second
            return _deny(next_guard, SourceDenialReason.RATE_LIMITED, (deficit + rate - 1) // rate)
        permit = SourcePermit(
            next_guard.caller, next_guard.source_id, next_guard.generation, now_ms
        )
        next_guard = next_guard._copy(
            tokens_milli=next_guard.tokens_milli - _SCALE,
            outstanding=(*next_guard.outstanding, permit),
        )
        return SourceDecision(next_guard, permit=permit)

    def record(
        self, permit: SourcePermit, outcome: SourceOutcome, now_ms: int
    ) -> ArtifactSourceGuard:
        if not isinstance(permit, SourcePermit):
            raise TypeError("permit must be a SourcePermit")
        if permit.caller.key != self.caller.key or permit.source_id != self.source_id:
            raise ValueError("permit does not belong to this source guard")
        _time(now_ms, self.now_ms)
        _time(now_ms, permit.issued_at_ms)
        if not isinstance(outcome, SourceOutcome):
            raise ValueError("outcome must be a SourceOutcome")
        index = next((i for i, item in enumerate(self.outstanding) if item is permit), None)
        if index is None:
            return self
        advanced = self._advance(now_ms)
        remaining = advanced.outstanding[:index] + advanced.outstanding[index + 1 :]
        if advanced.circuit_state is SourceCircuitState.HALF_OPEN:
            if outcome is SourceOutcome.FAILURE:
                result = advanced._trip(now_ms, advanced.policy.failure_threshold)
            else:
                result = advanced._copy(
                    circuit_state=SourceCircuitState.CLOSED,
                    consecutive_failures=0,
                    opened_at_ms=None,
                    generation=_next_generation(advanced.generation),
                    outstanding=(),
                )
        elif outcome is SourceOutcome.SUCCESS:
            result = advanced._copy(consecutive_failures=0, outstanding=remaining)
        else:
            failures = advanced.consecutive_failures + 1
            result = (
                advanced._trip(now_ms, failures)
                if failures >= advanced.policy.failure_threshold
                else advanced._copy(consecutive_failures=failures, outstanding=remaining)
            )
        return result
