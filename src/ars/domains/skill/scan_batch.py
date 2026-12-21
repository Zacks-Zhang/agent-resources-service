"""带结构预检、稳定错误分类和单项失败隔离的 Skill 批量扫描。"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import cast

from .artifact_errors import SkillError
from .artifact_scope import ensure_identifier, ensure_positive
from .scan_models import ScanResult
from .scan_types import ScanState

DEFAULT_MAX_SKILLS = 256
_PAIR_SIZE = 2


class BatchErrorCode(StrEnum):
    INVALID_INPUT = "invalid_input"
    SKILL_ERROR = "skill_error"
    INVALID_RESULT = "invalid_result"
    SCANNER_ERROR = "scanner_error"


@dataclass(frozen=True, slots=True)
class BatchScanLimits:
    max_skills: int = DEFAULT_MAX_SKILLS

    def __post_init__(self) -> None:
        ensure_positive(self.max_skills, "max_skills")


DEFAULT_BATCH_SCAN_LIMITS = BatchScanLimits()


@dataclass(frozen=True, slots=True)
class BatchScanResult:
    skill_id: str
    result: ScanResult | None = None
    error_code: BatchErrorCode | None = None

    def __post_init__(self) -> None:
        ensure_identifier(self.skill_id, "skill_id")
        if (self.result is None) == (self.error_code is None):
            raise ValueError("batch result must contain exactly one of result or error_code")
        if self.result is not None and not isinstance(self.result, ScanResult):
            raise TypeError("result must be a ScanResult")
        if self.error_code is not None and not isinstance(self.error_code, BatchErrorCode):
            raise TypeError("error_code must be a BatchErrorCode")

    @property
    def failed(self) -> bool:
        result = cast(ScanResult, self.result)
        return self.error_code is not None or result.state is not ScanState.PASSED


def _preflight_items[PayloadT](
    items: Iterable[tuple[str, PayloadT]], max_skills: int
) -> tuple[tuple[str, PayloadT], ...]:
    raw_items: list[object] = []
    for item in iter(items):
        if len(raw_items) == max_skills:
            raise ValueError("batch input exceeds max_skills")
        raw_items.append(item)

    checked: list[tuple[str, PayloadT]] = []
    seen: set[str] = set()
    for item in raw_items:
        if not isinstance(item, tuple) or len(item) != _PAIR_SIZE:
            raise TypeError("items must contain (skill_id, payload) pairs")
        skill_id, payload = item
        ensure_identifier(skill_id, "skill_id")
        if skill_id in seen:
            raise ValueError("batch skill_id values must be unique")
        seen.add(skill_id)
        checked.append((skill_id, cast(PayloadT, payload)))
    return tuple(checked)


def scan_many[PayloadT](
    items: Iterable[tuple[str, PayloadT]],
    scan: Callable[[PayloadT], ScanResult],
    *,
    limits: BatchScanLimits = DEFAULT_BATCH_SCAN_LIMITS,
) -> tuple[BatchScanResult, ...]:
    if not callable(scan):
        raise TypeError("scan must be callable")
    if not isinstance(limits, BatchScanLimits):
        raise TypeError("limits must be BatchScanLimits")
    prepared = _preflight_items(items, limits.max_skills)
    results: list[BatchScanResult] = []
    for skill_id, payload in prepared:
        try:
            scanned = scan(payload)
        except (TypeError, ValueError):
            results.append(BatchScanResult(skill_id, error_code=BatchErrorCode.INVALID_INPUT))
        except SkillError:
            results.append(BatchScanResult(skill_id, error_code=BatchErrorCode.SKILL_ERROR))
        except Exception:
            results.append(BatchScanResult(skill_id, error_code=BatchErrorCode.SCANNER_ERROR))
        else:
            if isinstance(scanned, ScanResult):
                results.append(BatchScanResult(skill_id, result=scanned))
            else:
                results.append(BatchScanResult(skill_id, error_code=BatchErrorCode.INVALID_RESULT))
    return tuple(results)
