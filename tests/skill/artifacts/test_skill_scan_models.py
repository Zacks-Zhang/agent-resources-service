"""扫描结果模型测试：判定、发现项与不可变扫描记录。"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from typing import Any, cast

import pytest

from ars.domains.skill import CallerScope, ScanFinding, ScanVerdict, SkillScan, file_digest

SCOPE = CallerScope(tenant_id="tenant-a", caller_id="caller-a")
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
DIGEST = file_digest(b"artifact")
VERDICT_FIELD = "verdict"


def _scan(**changes: object) -> SkillScan:
    base: dict[str, Any] = {
        "caller": SCOPE,
        "scan_id": "scan-1",
        "version_id": "version-1",
        "content_digest": DIGEST,
        "verdict": ScanVerdict.PASSED,
        "findings": (),
        "scanner_version": "scanner-1",
        "scanned_at": NOW,
    }
    base.update(changes)
    return SkillScan(**base)


class TestScanFinding:
    def test_finding_carries_a_stable_code_and_optional_path(self) -> None:
        finding = ScanFinding(code="zip_slip", path="../x", detail="escape")

        assert finding.to_mapping() == {
            "code": "zip_slip",
            "path": "../x",
            "detail": "escape",
        }

    def test_finding_path_is_optional(self) -> None:
        finding = ScanFinding(code="too_many_files", detail="limit")

        assert finding.path is None

    def test_finding_rejects_an_unsafe_code(self) -> None:
        with pytest.raises(ValueError):
            ScanFinding(code="bad code", detail="x")

    def test_finding_rejects_an_oversized_detail(self) -> None:
        with pytest.raises(ValueError):
            ScanFinding(code="zip_slip", detail="x" * 513)

    def test_finding_rejects_an_empty_detail(self) -> None:
        with pytest.raises(ValueError):
            ScanFinding(code="zip_slip", detail="")


class TestSkillScan:
    def test_scan_records_the_verdict_and_its_findings(self) -> None:
        finding = ScanFinding(code="zip_slip", path="../x", detail="escape")
        scan = _scan(verdict=ScanVerdict.FAILED, findings=(finding,))

        assert scan.passed is False
        assert scan.findings == (finding,)

    def test_a_passed_scan_reports_passed(self) -> None:
        assert _scan().passed is True

    def test_scan_to_mapping_exposes_the_contract_fields(self) -> None:
        payload = _scan().to_mapping()

        assert payload["scan_id"] == "scan-1"
        assert payload["verdict"] == "passed"
        assert payload["findings"] == []
        assert payload["scanned_at"] == NOW.isoformat()

    def test_scan_is_immutable(self) -> None:
        scan = _scan()

        with pytest.raises(FrozenInstanceError):
            setattr(scan, VERDICT_FIELD, ScanVerdict.FAILED)

    def test_scan_rejects_a_non_scan_finding(self) -> None:
        with pytest.raises(TypeError):
            _scan(findings=cast(Any, ("not-a-finding",)))

    def test_scan_rejects_a_malformed_digest(self) -> None:
        with pytest.raises(ValueError):
            _scan(content_digest="not-a-digest")

    def test_scan_rejects_an_empty_scanner_version(self) -> None:
        with pytest.raises(ValueError):
            _scan(scanner_version="")

    def test_scan_rejects_a_naive_timestamp(self) -> None:
        with pytest.raises(ValueError):
            _scan(scanned_at=datetime(2026, 12, 16, 12, 0))

    def test_scan_rejects_a_wrong_verdict_type(self) -> None:
        with pytest.raises(TypeError):
            _scan(verdict=cast(Any, "passed"))
