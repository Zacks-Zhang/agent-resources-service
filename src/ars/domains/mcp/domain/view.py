"""请求级只读视图句柄与 mapping 解析。"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from ._validation import ensure_digest, ensure_identifier, ensure_positive
from .catalog import CapabilityKind, CapabilityMapping, CapabilitySnapshot
from .errors import MappingNotFound
from .head import ViewHead
from .identity import ControlFacts, control_facts_digest
from .keys import KeyState


def _usable(signature_valid: bool, key_state: KeyState) -> bool:
    return signature_valid and key_state in (KeyState.ACTIVE, KeyState.RETIRING)


@dataclass(frozen=True, slots=True)
class ViewHandle:
    """一次调用固定的组合视图：所有字段在同一 head 上读取。"""

    head_epoch: int
    snapshot_revision: int
    snapshot_digest: str
    overlay_revision: int
    overlay_digest: str
    basis_digest: str
    signing_key_id: str
    signing_key_revision: int
    key_state: KeyState
    control_facts_digest: str
    signature_valid: bool
    usable: bool

    def __post_init__(self) -> None:
        ensure_positive(self.head_epoch, "head_epoch")
        ensure_positive(self.snapshot_revision, "snapshot_revision")
        ensure_digest(self.snapshot_digest, "snapshot_digest")
        ensure_positive(self.overlay_revision, "overlay_revision")
        ensure_digest(self.overlay_digest, "overlay_digest")
        ensure_digest(self.basis_digest, "basis_digest")
        ensure_identifier(self.signing_key_id, "signing_key_id")
        ensure_positive(self.signing_key_revision, "signing_key_revision")
        ensure_digest(self.control_facts_digest, "control_facts_digest")
        if not isinstance(self.signature_valid, bool) or not isinstance(self.usable, bool):
            raise ValueError("signature_valid and usable must be booleans")
        if self.usable != _usable(self.signature_valid, self.key_state):
            raise ValueError("usable must reflect signature validity and a non-revoked key state")

    @classmethod
    def from_facts(
        cls,
        *,
        head: ViewHead,
        snapshot: CapabilitySnapshot,
        facts: ControlFacts,
    ) -> ViewHandle:
        """用同一 head 上读取的 snapshot 与控制事实构造固定视图。"""

        if head.snapshot_revision != snapshot.snapshot_revision:
            raise ValueError("head does not reference the supplied snapshot")
        if head.snapshot_digest != snapshot.snapshot_digest:
            raise ValueError("head snapshot digest does not match the supplied snapshot")
        signature_valid = snapshot.signing_key_revision == facts.key_revision
        return cls(
            head_epoch=head.head_epoch,
            snapshot_revision=snapshot.snapshot_revision,
            snapshot_digest=snapshot.snapshot_digest,
            overlay_revision=head.overlay_revision,
            overlay_digest=head.overlay_digest,
            basis_digest=head.basis_digest,
            signing_key_id=snapshot.signing_key_id,
            signing_key_revision=snapshot.signing_key_revision,
            key_state=facts.state,
            control_facts_digest=control_facts_digest(facts),
            signature_valid=signature_valid,
            usable=_usable(signature_valid, facts.state),
        )


def resolve_mapping(
    snapshot: CapabilitySnapshot, *, capability_kind: CapabilityKind, public_name: str
) -> CapabilityMapping:
    """正向解析：按 (capability_kind, public name/URI) 找唯一映射。"""

    for mapping in snapshot.mappings:
        if mapping.capability_kind is capability_kind and mapping.public_name == public_name:
            return mapping
    raise MappingNotFound(f"no mapping for {capability_kind.value} {public_name}")


def resolve_mapping_by_id(snapshot: CapabilitySnapshot, *, mapping_id: UUID) -> CapabilityMapping:
    """反向解析：只按 mapping_id，不按原始 locator 猜测。"""

    for mapping in snapshot.mappings:
        if mapping.mapping_id == mapping_id:
            return mapping
    raise MappingNotFound(f"no mapping for {mapping_id}")
