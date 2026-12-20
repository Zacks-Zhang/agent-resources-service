from __future__ import annotations

from dataclasses import FrozenInstanceError
from typing import Any, cast

import pytest

from ars.domains.skill import scan_codes, scan_models, scan_types
from ars.domains.skill.artifact_errors import InvalidRequest
from ars.domains.skill.file_models import normalize_relative_path

DIGEST = "sha256:" + "a" * 64
END = 8
State, Finding, Result = (
    scan_types.ScanState,
    scan_models.ScanFinding,
    scan_models.ScanResult,
)
Severity, Location = scan_types.FindingSeverity, scan_types.FindingLocation
PENDING, RUNNING, PASSED, FAILED = State
ALLOWED = {(PENDING, RUNNING), (RUNNING, PASSED), (RUNNING, FAILED)}


def _raises(expected: Any, call: Any, *args: Any, **kwargs: Any) -> None:
    with pytest.raises(expected):
        call(*args, **kwargs)


def test_scan_types_enforce_the_complete_finite_contract() -> None:
    for current, target in ALLOWED:
        assert scan_types.transition_scan_state(current, target) is target
    for current in State:
        for target in State:
            if (current, target) not in ALLOWED:
                _raises(ValueError, scan_types.transition_scan_state, current, target)
    for bad in ("pending", "passed", "unknown", 1, None):
        _raises(ValueError, scan_types.transition_scan_state, cast(Any, bad), State.RUNNING)
        _raises(ValueError, scan_types.transition_scan_state, PENDING, cast(Any, bad))
    assert Location(0, 0) == Location(0, 0) and Location(3, END).end == END
    for start, end in ((-1, 0), (0, -1), (4, 3), (True, 2), (1, 1.0)):
        _raises(ValueError, Location, cast(Any, start), cast(Any, end))
    assert {severity.value for severity in Severity} == {"error", "warning"}


def test_finding_is_immutable_normalized_bounded_and_deterministic() -> None:
    location = Location(2, 9)
    code = scan_codes.CODE_DUPLICATE_PATH
    finding = Finding(code, Severity.ERROR, "references/./e\u0301.md", location)
    alias = Finding(code, Severity.ERROR, "references/\u00e9.md", location)
    assert finding.path == normalize_relative_path("references/e\u0301.md") == alias.path
    assert finding.digest == alias.digest and finding.digest.startswith("sha256:")
    for other in (
        Finding(code, Severity.ERROR, "references/other.md", location),
        Finding(code, Severity.ERROR, finding.path, Location(2, 10)),
    ):
        assert finding.digest != other.digest
    assert Finding(code, path=None).severity is Severity.ERROR
    with pytest.raises(FrozenInstanceError):
        cast(Any, finding).path = "other.md"
    for bad in ("unknown_code", "", None, 1):
        _raises(ValueError, Finding, cast(Any, bad))
    for bad in ("error", "ERROR", None):
        _raises(ValueError, Finding, scan_codes.CODE_ARCHIVE_INVALID, cast(Any, bad))
    for bad in ("../escape", "/absolute", "CON", "a\u200bb"):
        _raises(ValueError, Finding, scan_codes.CODE_ZIP_SLIP, path=bad)
    bad_location = cast(Any, (1, 2))
    _raises((TypeError, ValueError), Finding, scan_codes.CODE_ZIP_SLIP, location=bad_location)


def test_result_preserves_order_errors_and_fail_closed_construction() -> None:
    first = Finding(scan_codes.CODE_FILE_TOO_LARGE, path="z.txt", location=Location(1, 2))
    second = Finding(scan_codes.CODE_ARCHIVE_INVALID, path="a.txt")
    warning = Finding(scan_codes.CODE_HIDDEN_EXECUTABLE, Severity.WARNING, path="m.sh")
    result = Result.failed(DIGEST, findings=(warning, first, second, first))
    reordered = Result.failed(DIGEST, findings=(first, second, first, warning))
    assert result == reordered and result.findings == (second, first, first, warning)
    assert result.digest == reordered.digest
    assert result.digest != Result.failed(DIGEST, findings=(second, first, warning)).digest
    assert Result.passed(DIGEST, findings=(warning,)).findings == (warning,)
    assert Result.passed(DIGEST).state is PASSED
    assert Result.failed(DIGEST).state is FAILED
    with pytest.raises(FrozenInstanceError):
        cast(Any, result).state = PASSED

    failure = InvalidRequest(details={"field": "archive", "reason": "limit_exceeded"})
    error_only = Result.failed(DIGEST, error=failure)
    assert error_only.error is failure and error_only.state is FAILED
    assert error_only.error is not None and error_only.error.code == "invalid_request"
    assert dict(error_only.error.details) == dict(failure.details) and error_only.digest
    error_finding = Finding(scan_codes.CODE_EXPANSION_RATIO)
    combined = Result(FAILED, DIGEST, findings=(error_finding,), error=failure)
    assert combined.findings == (error_finding,) and combined.error is failure
    _raises(ValueError, Result, PASSED, DIGEST, findings=(error_finding,))
    _raises(ValueError, Result, PASSED, DIGEST, error=failure)
    _raises(ValueError, Result, PENDING, DIGEST)
    _raises(ValueError, Result, cast(Any, "passed"), DIGEST)
    _raises(ValueError, Result, FAILED, "sha256:" + "A" * 64)
    for findings in (cast(Any, [error_finding]), cast(Any, ("not-a-finding",))):
        _raises(TypeError, Result, FAILED, DIGEST, findings=findings)
    wrong = cast(Any, RuntimeError("not-skill-error"))
    _raises((TypeError, ValueError), Result, FAILED, DIGEST, error=wrong)
