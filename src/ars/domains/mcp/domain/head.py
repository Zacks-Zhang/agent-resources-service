"""每个 workspace 唯一的组合视图指针。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ._validation import (
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_nonempty,
    ensure_positive,
)


@dataclass(frozen=True, slots=True)
class ViewHead:
    """McpCapabilityViewHead：head_epoch 单调，复合引用 snapshot 与 overlay。"""

    workspace_id: str
    head_epoch: int
    snapshot_revision: int
    snapshot_digest: str
    overlay_revision: int
    overlay_digest: str
    basis_digest: str
    updated_at: datetime
    updated_by: str

    def __post_init__(self) -> None:
        ensure_identifier(self.workspace_id, "workspace_id")
        ensure_positive(self.head_epoch, "head_epoch")
        ensure_positive(self.snapshot_revision, "snapshot_revision")
        ensure_digest(self.snapshot_digest, "snapshot_digest")
        ensure_positive(self.overlay_revision, "overlay_revision")
        ensure_digest(self.overlay_digest, "overlay_digest")
        ensure_digest(self.basis_digest, "basis_digest")
        ensure_aware(self.updated_at, "updated_at")
        ensure_nonempty(self.updated_by, "updated_by")
