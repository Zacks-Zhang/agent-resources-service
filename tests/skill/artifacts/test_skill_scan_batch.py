"""批量扫描失败隔离测试：单个 Skill 失败不影响其它 Skill。"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, cast

import pytest

from ars.domains.skill import BatchScanResult, ScanFinding, ScanVerdict, scan_many


def _scan_ok(_payload: object) -> tuple[ScanVerdict, Sequence[ScanFinding]]:
    return ScanVerdict.PASSED, ()


def _scan_findings(_payload: object) -> tuple[ScanVerdict, Sequence[ScanFinding]]:
    return ScanVerdict.FAILED, (ScanFinding(code="zip_slip", path="../x", detail="escape"),)


def _scan_raises(_payload: object) -> tuple[ScanVerdict, Sequence[ScanFinding]]:
    raise ValueError("broken artifact")


class TestBatchIsolation:
    def test_one_failing_skill_does_not_stop_the_others(self) -> None:
        items = [("skill-a", b"a"), ("skill-b", b"broken"), ("skill-c", b"c")]

        def scan(payload: object) -> tuple[ScanVerdict, Sequence[ScanFinding]]:
            if payload == b"broken":
                return _scan_raises(payload)
            return _scan_ok(payload)

        results = scan_many(items, scan)

        assert [result.skill_id for result in results] == ["skill-a", "skill-b", "skill-c"]
        assert results[0].verdict is ScanVerdict.PASSED
        assert results[1].error_code == "ValueError"
        assert results[1].verdict is ScanVerdict.FAILED
        assert results[2].verdict is ScanVerdict.PASSED

    def test_a_failing_scan_does_not_leak_findings_into_other_results(self) -> None:
        items = [("skill-a", b"a"), ("skill-b", b"b")]

        def scan(payload: object) -> tuple[ScanVerdict, Sequence[ScanFinding]]:
            if payload == b"b":
                return _scan_findings(payload)
            return _scan_ok(payload)

        results = scan_many(items, scan)

        assert results[0].findings == ()
        assert results[1].findings[0].code == "zip_slip"

    def test_an_empty_batch_yields_no_results(self) -> None:
        assert scan_many([], _scan_ok) == ()

    def test_batch_result_marks_failures(self) -> None:
        results = scan_many([("skill-a", b"a")], _scan_findings)

        assert results[0].failed is True

    def test_batch_result_rejects_an_invalid_skill_id(self) -> None:
        with pytest.raises(ValueError):
            scan_many([("bad id", b"a")], _scan_ok)


class TestBatchScanResult:
    def test_result_requires_scan_findings(self) -> None:
        with pytest.raises(TypeError):
            BatchScanResult(
                skill_id="skill-a",
                verdict=ScanVerdict.FAILED,
                findings=cast(Any, ("not-a-finding",)),
            )

    def test_result_rejects_an_empty_error_code(self) -> None:
        with pytest.raises(ValueError):
            BatchScanResult(
                skill_id="skill-a",
                verdict=ScanVerdict.FAILED,
                error_code="",
            )

    def test_a_passing_result_is_not_failed(self) -> None:
        result = BatchScanResult(skill_id="skill-a", verdict=ScanVerdict.PASSED)

        assert result.failed is False
