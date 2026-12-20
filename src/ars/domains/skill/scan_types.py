"""Skill 扫描的有限状态与不可变定位类型。"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from .artifact_scope import ensure_bounded

__all__ = ["FindingLocation", "FindingSeverity", "ScanState", "transition_scan_state"]

_MAX_LOCATION = (1 << 63) - 1


class ScanState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"


class FindingSeverity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True, slots=True)
class FindingLocation:
    start: int
    end: int

    def __post_init__(self) -> None:
        ensure_bounded(self.start, "start", minimum=0, maximum=_MAX_LOCATION)
        ensure_bounded(self.end, "end", minimum=0, maximum=_MAX_LOCATION)
        if self.start > self.end:
            raise ValueError("finding location start must not exceed end")


_TRANSITIONS = frozenset(
    {
        (ScanState.PENDING, ScanState.RUNNING),
        (ScanState.RUNNING, ScanState.PASSED),
        (ScanState.RUNNING, ScanState.FAILED),
    }
)


def transition_scan_state(current: ScanState, target: ScanState) -> ScanState:
    if not isinstance(current, ScanState) or not isinstance(target, ScanState):
        raise ValueError("scan states must be valid ScanState values")
    if (current, target) not in _TRANSITIONS:
        raise ValueError(f"scan state transition is not allowed: {current} -> {target}")
    return target
