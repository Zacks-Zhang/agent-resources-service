from __future__ import annotations

import hashlib
from dataclasses import FrozenInstanceError
from typing import Any, cast

import pytest
from pytest_bdd import given, scenario, then, when

from ars.domains.skill import scan_engine
from ars.domains.skill.artifact_errors import InvalidRequest
from ars.domains.skill.file_models import SkillFile, SkillFileRole
from ars.domains.skill.scan_batch import (
    DEFAULT_BATCH_SCAN_LIMITS,
    BatchErrorCode,
    BatchScanLimits,
    BatchScanResult,
    scan_many,
)
from ars.domains.skill.scan_models import ScanFinding, ScanResult

FEATURE = "../../../features/skill/scan_batch_rules.feature"
SUBJECT = "sha256:" + "c" * 64
VALID_SKILL = b"---\nname: demo\n---\n# Instructions\n"
DEFAULT_QUOTA = 256
SECOND_CALL = 2
EXPECTED_CALLS = 2


@pytest.fixture
def scenario_state() -> dict[str, Any]:
    return {}


def _doc(path: str, content: bytes = VALID_SKILL) -> scan_engine.ScanDocument:
    digest = "sha256:" + hashlib.sha256(content).hexdigest()
    file = SkillFile(path, digest, len(content), SkillFileRole.REFERENCE)
    return scan_engine.ScanDocument(file, content)


@scenario(FEATURE, "Batch structure is rejected before any scan callback")
def test_batch_preflight_is_fail_closed() -> None:
    pass


@given("malformed batch inputs that violate size, identity, or pair structure")
def malformed_batches(scenario_state: dict[str, Any]) -> None:
    scenario_state["cases"] = (
        ((("a", 1), ("b", 2)), BatchScanLimits(1), ValueError),
        ((("a", 1), ("a", 2)), BatchScanLimits(2), ValueError),
        ((("../a", 1),), BatchScanLimits(1), ValueError),
        ((("a", 1, 2),), BatchScanLimits(1), TypeError),
        ((["a", 1],), BatchScanLimits(1), TypeError),
    )
    scenario_state["calls"] = 0


@when("batch scanning rejects the inputs")
def reject_batches(scenario_state: dict[str, Any]) -> None:
    def scanner(payload: object) -> ScanResult:
        scenario_state["calls"] += 1
        return ScanResult.passed(SUBJECT)

    checks: list[bool] = []
    for items, limits, expected in scenario_state["cases"]:
        with pytest.raises(expected):
            scan_many(items, scanner, limits=limits)
        checks.append(scenario_state["calls"] == 0)
    scenario_state["checks"] = checks


@then("every rejection occurs before any scan callback")
def assert_preflight_rejections(scenario_state: dict[str, Any]) -> None:
    assert all(scenario_state["checks"])


@scenario(FEATURE, "Batch execution preserves order and isolates failures")
def test_batch_execution_order_and_isolation() -> None:
    pass


@given("an ordered batch whose scanner succeeds, fails, and throws")
def ordered_batch(scenario_state: dict[str, Any]) -> None:
    scenario_state["items"] = [("first", object()), ("broken", object()), ("last", object())]
    scenario_state["before"] = list(scenario_state["items"])
    scenario_state["events"] = []


@when("the batch is scanned once")
def scan_ordered_batch(scenario_state: dict[str, Any]) -> None:
    def scanner(payload: object) -> ScanResult:
        scenario_state["events"].append(id(payload))
        if len(scenario_state["events"]) == SECOND_CALL:
            raise RuntimeError("private scanner detail")
        return ScanResult.passed(SUBJECT)

    scenario_state["results"] = scan_many(scenario_state["items"], scanner)


@then("later items still run and only the failing item receives a stable error code")
def assert_ordered_batch(scenario_state: dict[str, Any]) -> None:
    results = scenario_state["results"]
    assert scenario_state["items"] == scenario_state["before"]
    assert [item.skill_id for item in results] == ["first", "broken", "last"]
    assert scenario_state["events"] == [id(item[1]) for item in scenario_state["items"]]
    assert results[0].failed is False and results[2].failed is False
    assert results[1].error_code is BatchErrorCode.SCANNER_ERROR and results[1].result is None
    assert "private scanner detail" not in repr(results[1])


def test_limits_and_results_are_immutable_and_validate_construction() -> None:
    assert DEFAULT_BATCH_SCAN_LIMITS.max_skills == DEFAULT_QUOTA
    for value in (0, -1, True, "1"):
        with pytest.raises(ValueError):
            BatchScanLimits(cast(Any, value))
    limits = BatchScanLimits(2)
    with pytest.raises(FrozenInstanceError):
        cast(Any, limits).max_skills = 3
    passed = ScanResult.passed(SUBJECT)
    failed = ScanResult.failed(SUBJECT, findings=(ScanFinding("entrypoint_missing"),))
    assert BatchScanResult("ok", result=passed).failed is False
    assert BatchScanResult("bad", result=failed).failed is True
    assert BatchScanResult("error", error_code=BatchErrorCode.SKILL_ERROR).failed is True
    with pytest.raises(ValueError):
        BatchScanResult("none")
    with pytest.raises(ValueError):
        BatchScanResult("both", passed, BatchErrorCode.INVALID_INPUT)
    with pytest.raises(TypeError):
        BatchScanResult("wrong", cast(Any, object()))
    with pytest.raises(TypeError):
        BatchScanResult("wrong", error_code=cast(Any, "scanner_error"))
    with pytest.raises(ValueError):
        BatchScanResult("../bad", result=passed)
    with pytest.raises(FrozenInstanceError):
        cast(Any, BatchScanResult("ok", result=passed)).skill_id = "new"


def test_batch_preserves_structured_failed_and_independent_scan_limits() -> None:
    finding = ScanFinding("invalid_utf8", path="bad.txt")
    structured = ScanResult.failed(SUBJECT, findings=(finding,), error=InvalidRequest())
    scanner_results = iter((structured, ScanResult.passed(SUBJECT)))
    results = scan_many((("failed", 1), ("passed", 2)), lambda _payload: next(scanner_results))
    assert results[0].result is structured and results[0].failed is True
    assert results[1].result == ScanResult.passed(SUBJECT) and results[1].failed is False

    def limited_scanner(
        payload: tuple[tuple[scan_engine.ScanDocument, ...], scan_engine.ScanLimits],
    ) -> ScanResult:
        documents, limits = payload
        return scan_engine.scan_documents(SUBJECT, documents, limits=limits)

    items = (
        ("too-many", ((_doc("SKILL.md"), _doc("extra")), scan_engine.ScanLimits(1, 100, 100))),
        ("passes", ((_doc("SKILL.md"),), scan_engine.ScanLimits(1, 100, 100))),
    )
    limited = scan_many(items, limited_scanner)
    assert limited[0].result is not None
    assert [item.code for item in limited[0].result.findings] == ["too_many_files"]
    assert limited[1].result == ScanResult.passed(SUBJECT)


def test_batch_classifies_every_exception_and_invalid_return_without_stopping() -> None:
    outcomes: list[object] = [
        TypeError("secret-type"),
        ValueError("secret-value"),
        InvalidRequest(),
        RuntimeError("secret-runtime"),
        object(),
        ScanResult.passed(SUBJECT),
    ]
    seen: list[object] = []

    def scanner(payload: object) -> ScanResult:
        seen.append(payload)
        outcome = outcomes[len(seen) - 1]
        if isinstance(outcome, BaseException):
            raise outcome
        return cast(ScanResult, outcome)

    items = tuple((f"item-{index}", object()) for index in range(len(outcomes)))
    results = scan_many(items, scanner)
    assert seen == [payload for _, payload in items]
    assert [item.error_code for item in results] == [
        BatchErrorCode.INVALID_INPUT,
        BatchErrorCode.INVALID_INPUT,
        BatchErrorCode.SKILL_ERROR,
        BatchErrorCode.SCANNER_ERROR,
        BatchErrorCode.INVALID_RESULT,
        None,
    ]
    assert results[-1].result == ScanResult.passed(SUBJECT)
    for result in results[:-1]:
        assert result.result is None and result.failed is True
        assert all(
            secret not in repr(result)
            for secret in ("secret-type", "secret-value", "secret-runtime")
        )


def test_batch_rejects_invalid_call_arguments_and_never_catches_base_exceptions() -> None:
    with pytest.raises(TypeError):
        scan_many((), cast(Any, None))
    with pytest.raises(TypeError):
        scan_many(cast(Any, None), lambda _payload: ScanResult.passed(SUBJECT))
    with pytest.raises(TypeError):
        scan_many((), lambda _payload: ScanResult.passed(SUBJECT), limits=cast(Any, None))
    assert scan_many((), lambda _payload: ScanResult.passed(SUBJECT)) == ()

    calls = 0

    def base_failure(_payload: object) -> ScanResult:
        nonlocal calls
        calls += 1
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        scan_many((("first", 1), ("second", 2)), base_failure)
    assert calls == 1


def test_batch_preflight_stops_after_limit_plus_one_and_accepts_exact_limit() -> None:
    consumed: list[int] = []

    def endless():
        for index in range(100):
            consumed.append(index)
            yield (f"id-{index}", object())

    calls = 0

    def scanner(_payload: object) -> ScanResult:
        nonlocal calls
        calls += 1
        return ScanResult.passed(SUBJECT)

    with pytest.raises(ValueError):
        scan_many(endless(), scanner, limits=BatchScanLimits(2))
    assert consumed == [0, 1, 2] and calls == 0
    exact = scan_many((("a", 1), ("b", 2)), scanner, limits=BatchScanLimits(2))
    assert [item.skill_id for item in exact] == ["a", "b"] and calls == EXPECTED_CALLS
