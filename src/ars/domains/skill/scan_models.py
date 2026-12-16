"""Skill 扫描结果模型：判定、发现项与不可变扫描记录。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from .artifact_scope import (
    CallerScope,
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    ensure_text,
    require_instance,
)

__all__ = ["ScanFinding", "ScanVerdict", "SkillScan"]

_MAX_DETAIL = 512


class ScanVerdict(StrEnum):
    """扫描判定；只有 PASSED 的版本才可能进入发布状态机的 verified 节点。"""

    PASSED = "passed"
    FAILED = "failed"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class ScanFinding:
    """单条扫描发现项：稳定代码、受影响路径与脱敏说明。"""

    code: str
    path: str | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        ensure_identifier(self.code, "code")
        if self.path is not None:
            ensure_text(self.path, "path", limit=1024)
        ensure_text(self.detail, "detail", limit=_MAX_DETAIL)

    def to_mapping(self) -> dict[str, object]:
        return {"code": self.code, "path": self.path, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class SkillScan:
    """一次扫描的不可变记录：目标版本、判定、发现项与扫描时刻。"""

    caller: CallerScope
    scan_id: str
    version_id: str
    content_digest: str
    verdict: ScanVerdict
    findings: tuple[ScanFinding, ...]
    scanner_version: str
    scanned_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.scan_id, "scan_id")
        ensure_identifier(self.version_id, "version_id")
        ensure_digest(self.content_digest, "content_digest")
        require_instance(self.verdict, ScanVerdict, "verdict")
        findings = tuple(self.findings)
        for finding in findings:
            require_instance(finding, ScanFinding, "finding")
        object.__setattr__(self, "findings", findings)
        ensure_nonempty(self.scanner_version, "scanner_version")
        ensure_aware(self.scanned_at, "scanned_at")

    @property
    def passed(self) -> bool:
        return self.verdict is ScanVerdict.PASSED

    def to_mapping(self) -> dict[str, object]:
        return {
            "scan_id": self.scan_id,
            "version_id": self.version_id,
            "content_digest": self.content_digest,
            "verdict": self.verdict.value,
            "findings": [finding.to_mapping() for finding in self.findings],
            "scanner_version": self.scanner_version,
            "scanned_at": self.scanned_at.isoformat(),
        }
