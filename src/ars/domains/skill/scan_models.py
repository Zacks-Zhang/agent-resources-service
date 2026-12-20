"""不可变、确定性的 Skill 扫描 finding 与结果模型。"""

from __future__ import annotations

from dataclasses import dataclass

from ars.contracts.canonicalization import sha256_digest

from . import scan_codes
from .artifact_errors import SkillError
from .artifact_scope import ensure_digest
from .file_models import normalize_relative_path
from .scan_types import FindingLocation, FindingSeverity, ScanState

__all__ = ["ScanFinding", "ScanResult"]

_CODES = frozenset(getattr(scan_codes, name) for name in scan_codes.__all__)
_SEVERITY_ORDER = {FindingSeverity.ERROR: 0, FindingSeverity.WARNING: 1}
_TERMINAL_STATES = frozenset({ScanState.PASSED, ScanState.FAILED})


@dataclass(frozen=True, slots=True)
class ScanFinding:
    code: str
    severity: FindingSeverity = FindingSeverity.ERROR
    path: str | None = None
    location: FindingLocation | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.code, str) or self.code not in _CODES:
            raise ValueError("finding code must be a stable scan code")
        if not isinstance(self.severity, FindingSeverity):
            raise ValueError("finding severity must be a FindingSeverity")
        normalized_path = None if self.path is None else normalize_relative_path(self.path)
        if self.location is not None and not isinstance(self.location, FindingLocation):
            raise TypeError("finding location must be a FindingLocation")
        object.__setattr__(self, "path", normalized_path)

    @property
    def digest(self) -> str:
        location = None if self.location is None else [self.location.start, self.location.end]
        return "sha256:" + sha256_digest(
            {
                "code": self.code,
                "severity": self.severity.value,
                "path": self.path,
                "location": location,
            }
        )

    @property
    def _sort_key(self) -> tuple[object, ...]:
        position = (-1, -1) if self.location is None else (self.location.start, self.location.end)
        prefix = (_SEVERITY_ORDER[self.severity], self.path is None, self.path or "")
        return (*prefix, *position, self.code)


@dataclass(frozen=True, slots=True)
class ScanResult:
    state: ScanState
    subject_digest: str
    findings: tuple[ScanFinding, ...] = ()
    error: SkillError | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.state, ScanState) or self.state not in _TERMINAL_STATES:
            raise ValueError("scan result state must be terminal")
        ensure_digest(self.subject_digest, "subject_digest")
        if not isinstance(self.findings, tuple) or any(
            not isinstance(finding, ScanFinding) for finding in self.findings
        ):
            raise TypeError("findings must be a tuple of ScanFinding instances")
        if self.error is not None and not isinstance(self.error, SkillError):
            raise TypeError("error must be a SkillError")
        ordered = tuple(sorted(self.findings, key=lambda finding: finding._sort_key))
        if self.state is ScanState.PASSED and (
            self.error is not None
            or any(finding.severity is FindingSeverity.ERROR for finding in ordered)
        ):
            raise ValueError("a passed scan cannot contain errors")
        object.__setattr__(self, "findings", ordered)

    @classmethod
    def passed(cls, subject_digest: str, *, findings: tuple[ScanFinding, ...] = ()) -> ScanResult:
        return cls(ScanState.PASSED, subject_digest, findings=findings)

    @classmethod
    def failed(
        cls,
        subject_digest: str,
        *,
        findings: tuple[ScanFinding, ...] = (),
        error: SkillError | None = None,
    ) -> ScanResult:
        return cls(ScanState.FAILED, subject_digest, findings=findings, error=error)

    @property
    def digest(self) -> str:
        error = (
            None
            if self.error is None
            else {
                "code": self.error.code,
                "status_code": self.error.status_code,
                "retryable": self.error.retryable,
                "details": dict(self.error.details),
            }
        )
        return "sha256:" + sha256_digest(
            {
                "state": self.state.value,
                "subject_digest": self.subject_digest,
                "findings": [finding.digest for finding in self.findings],
                "error": error,
            }
        )
