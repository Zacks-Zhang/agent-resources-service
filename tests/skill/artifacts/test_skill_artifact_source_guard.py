from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
from typing import Any, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import artifact_source_guard as g
from ars.domains.skill.artifact_scope import CallerScope

scenarios("../../../features/skill/artifact_source_guard.feature")
MAX, TOKEN, MID = (1 << 63) - 1, 1000, 500
S, OUT, R = g.SourceCircuitState, g.SourceOutcome, g.SourceDenialReason
DEFAULTS = {"burst": 1, "refill_per_second": 1, "failure_threshold": 1, "open_ms": 10}


def _c(caller: str = "caller") -> CallerScope:
    return CallerScope("tenant", caller)


def _p(**kw: Any) -> g.SourceGuardPolicy:
    return g.SourceGuardPolicy(**(DEFAULTS | kw))


def _g(caller: str = "caller", policy: g.SourceGuardPolicy | None = None) -> g.ArtifactSourceGuard:
    return g.ArtifactSourceGuard.open(_c(caller), "source-1", policy or _p())


def _no(maker: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        cast(Any, maker)()


def _permit(state: g.ArtifactSourceGuard, now: int = 0) -> tuple[g.SourceDecision, g.SourcePermit]:
    decision = state.acquire(now)
    assert decision.permit is not None
    return decision, decision.permit


@given("a deterministic caller source guard", target_fixture="state")
def fixture() -> dict[str, Any]:
    return {"state": _g(policy=_p(burst=1, refill_per_second=2))}


@when("its token bucket drains and refills")
def exercise(state: dict[str, Any]) -> None:
    one = state["state"].acquire(0)
    state["one"], state["limited"] = one, one.next_guard.acquire(0)
    state["later"] = one.next_guard.acquire(MID)


@then("its retry bound is exact and caller isolation is preserved")
def result(state: dict[str, Any]) -> None:
    assert state["one"].permit is not None
    limited = state["limited"]
    assert limited.denial is R.RATE_LIMITED
    assert (limited.retry_after_ms, limited.next_guard.tokens_milli) == (MID, 0)
    assert state["later"].permit is not None and state["later"].next_guard.tokens_milli == 0


def test_values_and_validation() -> None:
    assert [v.value for v in S] == ["closed", "open", "half_open"]
    assert [v.value for v in OUT] == ["success", "failure"]
    assert [v.value for v in R] == ["rate_limited", "circuit_open", "probe_in_flight"]
    policy = g.SourceGuardPolicy(MAX, MAX, MAX, MAX)
    with pytest.raises(FrozenInstanceError):
        cast(Any, policy).burst = 1
    for field in DEFAULTS:
        for bad in (False, 0, -1, MAX + 1, 1.0, "1"):
            _no(lambda field=field, bad=bad: _p(**dict(DEFAULTS, **{field: bad})))
    permit = g.SourcePermit(_c(), "source-1", 0, 0)
    # fmt: off
    invalid_permits = ((object(), "source-1", 0, 0), (_c(), "bad id", 0, 0),
        (_c(), "source-1", -1, 0), (_c(), "source-1", True, 0),
        (_c(), "source-1", MAX + 1, 0), (_c(), "source-1", 0, -1),
        (_c(), "source-1", 0, True), (_c(), "source-1", 0, MAX + 1))
    # fmt: on
    for values in invalid_permits:
        _no(lambda values=values: cast(Any, g.SourcePermit)(*values))
    state = _g()
    assert g.SourceDecision(state, permit=permit).permit is permit
    assert g.SourceDecision(state, denial=R.RATE_LIMITED, retry_after_ms=1)
    assert g.SourceDecision(state, denial=R.PROBE_IN_FLIGHT)
    # fmt: off
    invalid_decisions = ({}, {"permit": permit, "denial": R.RATE_LIMITED},
        {"permit": permit, "retry_after_ms": 0}, {"denial": R.CIRCUIT_OPEN, "retry_after_ms": 0})
    # fmt: on
    for kwargs in invalid_decisions:
        _no(lambda kwargs=kwargs: cast(Any, g.SourceDecision)(state, **kwargs))
    # fmt: off
    invalid_open = ((object(), "source-1", _p(), 0), (_c(), "bad id", _p(), 0),
        (_c(), "source-1", object(), 0), (_c(), "source-1", _p(), -1),
        (_c(), "source-1", _p(), True), (_c(), "source-1", _p(), MAX + 1))
    # fmt: on
    for args in invalid_open:
        _no(lambda args=args: cast(Any, g.ArtifactSourceGuard.open)(*args))


def test_bucket_circuit_and_record_edges() -> None:
    policy = _p(burst=2, failure_threshold=2)
    state = _g(policy=policy)
    assert (state.tokens_milli, state.generation) == (2 * TOKEN, 0)
    for bad in (-1, True, MAX + 1):
        _no(lambda bad=bad: state.acquire(bad))
    first, a = _permit(state)
    second, b = _permit(first.next_guard)
    limited = second.next_guard.acquire(0)
    assert (limited.denial, limited.retry_after_ms, limited.next_guard.tokens_milli) == (
        R.RATE_LIMITED,
        TOKEN,
        0,
    )
    partial = limited.next_guard.acquire(MID)
    assert (partial.retry_after_ms, partial.next_guard.tokens_milli) == (MID, MID)
    full = limited.next_guard.acquire(MAX)
    assert full.permit is not None and full.next_guard.tokens_milli == TOKEN
    other = g.ArtifactSourceGuard.open(_c("other"), "source-1", policy)
    assert other.acquire(0).next_guard.tokens_milli == TOKEN
    _no(lambda: replace(second.next_guard, now_ms=1).acquire(0))
    # fmt: off
    invalid_records = ((object(), OUT.SUCCESS, 0),
        (g.SourcePermit(_c("other"), "source-1", 0, 0), OUT.SUCCESS, 0),
        (a, OUT.SUCCESS, -1), (a, cast(Any, "success"), 0))
    # fmt: on
    for values in invalid_records:
        _no(lambda values=values: cast(Any, second.next_guard.record)(*values))
    _no(
        lambda: replace(state, now_ms=0).record(
            g.SourcePermit(_c(), "source-2", 0, 0), OUT.SUCCESS, 0
        )
    )
    _no(
        lambda: replace(state, now_ms=0).record(
            g.SourcePermit(_c(), "source-1", 0, 2), OUT.SUCCESS, 1
        )
    )
    below = replace(second.next_guard, consecutive_failures=1).record(a, OUT.FAILURE, 0)
    assert (below.circuit_state, below.generation, below.outstanding) == (S.OPEN, 1, ())
    assert below.record(b, OUT.SUCCESS, 9) is below
    reset = second.next_guard.record(a, OUT.SUCCESS, 0)
    assert (reset.consecutive_failures, reset.outstanding) == (0, (b,))
    opened = second.next_guard.record(a, OUT.FAILURE, 0).record(b, OUT.FAILURE, 0)
    assert (opened.circuit_state, opened.generation) == (S.OPEN, 1)
    assert opened.record(a, OUT.FAILURE, 1) is opened
    cool = opened.acquire(5)
    assert (cool.denial, cool.retry_after_ms) == (R.CIRCUIT_OPEN, 5)
    half = opened.acquire(TOKEN)
    assert half.next_guard.circuit_state is S.HALF_OPEN and half.permit is not None
    second_probe = half.next_guard.acquire(TOKEN)
    assert (second_probe.denial, second_probe.retry_after_ms) == (R.PROBE_IN_FLIGHT, None)
    failed = half.next_guard.record(half.permit, OUT.FAILURE, TOKEN)
    assert failed.circuit_state is S.OPEN and failed.generation == opened.generation + 2
    again = failed.acquire(2 * TOKEN)
    assert again.permit is not None
    closed = again.next_guard.record(again.permit, OUT.SUCCESS, 2 * TOKEN)
    assert closed.circuit_state is S.CLOSED and closed.generation == failed.generation + 2
    malformed = replace(opened, outstanding=(a,))
    assert malformed.record(a, OUT.SUCCESS, 0) is malformed
