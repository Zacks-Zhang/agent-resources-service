"""批量扫描的失败隔离。

单个 Skill 的解析或扫描失败只影响该 Skill；批次中其它 Skill 必须继续得到结果。
失败以稳定的错误码返回，不中断整批，也不把失败原因写入其它 Skill 的结果。
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .artifact_scope import ensure_identifier, ensure_nonempty
from .scan_models import ScanFinding, ScanVerdict

__all__ = ["BatchScanResult", "scan_many"]


@dataclass(frozen=True, slots=True)
class BatchScanResult:
    """批次中单个 Skill 的扫描结果。"""

    skill_id: str
    verdict: ScanVerdict
    findings: tuple[ScanFinding, ...] = ()
    error_code: str | None = None

    def __post_init__(self) -> None:
        ensure_identifier(self.skill_id, "skill_id")
        findings = tuple(self.findings)
        for finding in findings:
            if not isinstance(finding, ScanFinding):
                raise TypeError("findings must contain ScanFinding values")
        object.__setattr__(self, "findings", findings)
        if self.error_code is not None:
            ensure_nonempty(self.error_code, "error_code")

    @property
    def failed(self) -> bool:
        return self.error_code is not None or self.verdict is not ScanVerdict.PASSED


def scan_many(
    items: Sequence[tuple[str, object]],
    scan: Callable[[object], tuple[ScanVerdict, Sequence[ScanFinding]]],
) -> tuple[BatchScanResult, ...]:
    """逐项调用扫描函数；单项异常被隔离成该项的失败结果。

    ``scan`` 是接受单个条目并返回 ``(verdict, findings)`` 的可调用对象。
    """

    results: list[BatchScanResult] = []
    for skill_id, payload in items:
        ensure_identifier(skill_id, "skill_id")
        try:
            verdict, findings = scan(payload)
        except Exception as error:
            results.append(
                BatchScanResult(
                    skill_id=skill_id,
                    verdict=ScanVerdict.FAILED,
                    error_code=type(error).__name__,
                )
            )
            continue
        results.append(
            BatchScanResult(skill_id=skill_id, verdict=verdict, findings=tuple(findings))
        )
    return tuple(results)
