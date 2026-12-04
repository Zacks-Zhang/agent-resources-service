"""授权无关的路由就绪状态 overlay 与完整性校验。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from ._validation import ensure_aware, ensure_digest, ensure_identifier, ensure_positive
from .catalog import CapabilitySnapshot
from .errors import OverlayIncomplete


class AvailabilityReason(StrEnum):
    UNBOUND = "unbound"
    DISABLED = "disabled"
    BINDING_REVISION_MISSING = "binding_revision_missing"
    UPSTREAM_UNAVAILABLE = "upstream_unavailable"
    TRUST_REVOKED = "trust_revoked"
    TRUST_VIEW_STALE = "trust_view_stale"
    STATE_UNKNOWN = "state_unknown"


@dataclass(frozen=True, slots=True)
class RouteAvailabilityEntry:
    """单个 mapping 的显式路由状态；未提及绝不等于 available。"""

    mapping_id: UUID
    available: bool
    reason: AvailabilityReason | None
    binding_control_revision: int
    trust_view_revision: int
    health_revision: int
    observed_at: datetime
    retry_after: datetime | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.mapping_id, UUID):
            raise ValueError("mapping_id must be a UUID")
        if not isinstance(self.available, bool):
            raise ValueError("available must be a boolean")
        if self.available and self.reason is not None:
            raise ValueError("available rows must not carry an unavailable reason")
        if not self.available and self.reason is None:
            raise ValueError("unavailable rows require a reason")
        ensure_positive(self.binding_control_revision, "binding_control_revision", allow_zero=True)
        ensure_positive(self.trust_view_revision, "trust_view_revision", allow_zero=True)
        ensure_positive(self.health_revision, "health_revision", allow_zero=True)
        ensure_aware(self.observed_at, "observed_at")
        if self.retry_after is not None:
            ensure_aware(self.retry_after, "retry_after")


@dataclass(frozen=True, slots=True)
class RouteAvailabilityOverlay:
    """绑定一个 snapshot revision 的完整不可变 overlay。"""

    workspace_id: str
    snapshot_revision: int
    overlay_revision: int
    overlay_digest: str
    basis_digest: str
    mapping_count: int
    entries: tuple[RouteAvailabilityEntry, ...]
    created_at: datetime

    def __post_init__(self) -> None:
        ensure_identifier(self.workspace_id, "workspace_id")
        ensure_positive(self.snapshot_revision, "snapshot_revision")
        ensure_positive(self.overlay_revision, "overlay_revision")
        ensure_digest(self.overlay_digest, "overlay_digest")
        ensure_digest(self.basis_digest, "basis_digest")
        ensure_positive(self.mapping_count, "mapping_count", allow_zero=True)
        ensure_aware(self.created_at, "created_at")
        if self.mapping_count != len(self.entries):
            raise OverlayIncomplete("mapping_count does not match the overlay entries")
        identifiers = [entry.mapping_id for entry in self.entries]
        if len(set(identifiers)) != len(identifiers):
            raise OverlayIncomplete("overlay contains duplicate mapping rows")


def validate_overlay_completeness(
    snapshot: CapabilitySnapshot, overlay: RouteAvailabilityOverlay
) -> None:
    """overlay 必须为 snapshot 的每个 mapping 恰好提供一行。"""

    if (
        overlay.workspace_id != snapshot.workspace_id
        or overlay.snapshot_revision != snapshot.snapshot_revision
    ):
        raise OverlayIncomplete("overlay is not bound to this snapshot")
    identifiers = [entry.mapping_id for entry in overlay.entries]
    if overlay.mapping_count != len(snapshot.mappings):
        raise OverlayIncomplete("mapping_count does not match the snapshot")
    if set(identifiers) != {mapping.mapping_id for mapping in snapshot.mappings}:
        raise OverlayIncomplete("overlay mapping set differs from the snapshot")
