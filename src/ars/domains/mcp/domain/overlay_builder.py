"""由 snapshot mapping 与控制事实构建完整 overlay；未提及的 mapping 一律不可用。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from ._validation import ensure_aware, ensure_positive
from .catalog import CapabilityMapping
from .identity import OverlayBasis, digest_payload, overlay_basis_digest
from .overlay import (
    AvailabilityReason,
    RouteAvailabilityEntry,
    RouteAvailabilityOverlay,
)


@dataclass(frozen=True, slots=True)
class MappingControlFacts:
    """单个 mapping 的当前控制事实；缺失即不可用。"""

    available: bool
    reason: AvailabilityReason
    binding_control_revision: int
    trust_view_revision: int
    health_revision: int
    observed_at: datetime
    retry_after: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.available, bool):
            raise ValueError("available must be a boolean")
        if not isinstance(self.reason, AvailabilityReason):
            raise TypeError("reason must be an AvailabilityReason")
        ensure_positive(self.binding_control_revision, "binding_control_revision", allow_zero=True)
        ensure_positive(self.trust_view_revision, "trust_view_revision", allow_zero=True)
        ensure_positive(self.health_revision, "health_revision", allow_zero=True)
        ensure_aware(self.observed_at, "observed_at")
        if self.retry_after is not None:
            ensure_aware(self.retry_after, "retry_after")


def _unknown_facts(now: datetime) -> MappingControlFacts:
    return MappingControlFacts(
        available=False,
        reason=AvailabilityReason.STATE_UNKNOWN,
        binding_control_revision=0,
        trust_view_revision=0,
        health_revision=0,
        observed_at=now,
    )


@dataclass(frozen=True, slots=True)
class OverlayRequest:
    workspace_id: str
    snapshot_revision: int
    mappings: Sequence[CapabilityMapping]
    facts: Mapping[str, MappingControlFacts]
    basis: OverlayBasis
    now: datetime
    overlay_revision: int = 1


def build_overlay(request: OverlayRequest) -> RouteAvailabilityOverlay:
    """为 snapshot 的每个 mapping 生成一行；缺失事实显式标记 state_unknown。"""

    entries = []
    for mapping in sorted(request.mappings, key=lambda item: item.mapping_id):
        control = request.facts.get(str(mapping.mapping_id), _unknown_facts(request.now))
        reason = None if control.available else control.reason
        entries.append(
            RouteAvailabilityEntry(
                mapping_id=mapping.mapping_id,
                available=control.available,
                reason=reason,
                binding_control_revision=control.binding_control_revision,
                trust_view_revision=control.trust_view_revision,
                health_revision=control.health_revision,
                observed_at=control.observed_at,
                retry_after=control.retry_after,
            )
        )
    return RouteAvailabilityOverlay(
        workspace_id=request.workspace_id,
        snapshot_revision=request.snapshot_revision,
        overlay_revision=request.overlay_revision,
        overlay_digest=overlay_digest(request.workspace_id, request.snapshot_revision, entries),
        basis_digest=overlay_basis_digest(request.basis),
        mapping_count=len(entries),
        entries=tuple(entries),
        created_at=request.now,
    )


def overlay_digest(
    workspace_id: str, snapshot_revision: int, entries: Sequence[RouteAvailabilityEntry]
) -> str:
    """重算 overlay 摘要；读取路径用它证明加载的行等于已发布摘要。"""

    return digest_payload(
        {
            "workspace_id": workspace_id,
            "snapshot_revision": snapshot_revision,
            "entries": [
                {
                    "mapping_id": str(entry.mapping_id),
                    "available": entry.available,
                    "reason": entry.reason.value if entry.reason is not None else None,
                    "binding_control_revision": entry.binding_control_revision,
                    "trust_view_revision": entry.trust_view_revision,
                    "health_revision": entry.health_revision,
                    "observed_at": entry.observed_at.astimezone(UTC).isoformat(),
                    "retry_after": (
                        entry.retry_after.astimezone(UTC).isoformat()
                        if entry.retry_after is not None
                        else None
                    ),
                }
                for entry in entries
            ],
        }
    )
