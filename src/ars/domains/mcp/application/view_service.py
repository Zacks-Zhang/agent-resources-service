"""请求级只读视图：同一 head 上加载 snapshot/overlay 并验签。"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from ars.domains.mcp.application.errors import CapabilityViewUnavailable
from ars.domains.mcp.application.ports import CapabilityViewRepository, SigningKeyRepository
from ars.domains.mcp.domain.catalog import (
    CapabilityKind,
    CapabilityMapping,
    CapabilitySnapshot,
)
from ars.domains.mcp.domain.errors import SigningKeyUnusable
from ars.domains.mcp.domain.identity import ControlFacts, control_facts_digest
from ars.domains.mcp.domain.keys import KeyState, SigningKey
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.ports import Clock, SnapshotSigner
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.view import ViewHandle, resolve_mapping, resolve_mapping_by_id


@dataclass(frozen=True, slots=True)
class OpenedCapabilityView:
    """固定在单个 head 上的只读视图及其目录/overlay。"""

    handle: ViewHandle
    snapshot: CapabilitySnapshot
    overlay: RouteAvailabilityOverlay

    def __post_init__(self) -> None:
        if (
            self.handle.snapshot_revision != self.snapshot.snapshot_revision
            or self.handle.snapshot_digest != self.snapshot.snapshot_digest
            or self.handle.overlay_revision != self.overlay.overlay_revision
        ):
            raise CapabilityViewUnavailable("view handle does not match its snapshot and overlay")


class CapabilityViewService:
    """open_capability_view 与 mapping 解析的唯一入口。"""

    def __init__(
        self,
        *,
        views: CapabilityViewRepository,
        keys: SigningKeyRepository,
        signer: SnapshotSigner,
        clock: Clock,
    ) -> None:
        self._views = views
        self._keys = keys
        self._signer = signer
        self._clock = clock

    async def open_capability_view(self, scope: CallerScope) -> OpenedCapabilityView:
        head = await self._views.load_head(scope)
        if head is None:
            raise CapabilityViewUnavailable("no published capability view head")
        stored = await self._views.load_snapshot(scope, head.snapshot_revision)
        overlay = await self._views.load_overlay(
            scope, head.snapshot_revision, head.overlay_revision
        )
        if stored is None or overlay is None:
            raise CapabilityViewUnavailable("published head references an invisible view")
        key = await self._keys.current_key(stored.snapshot.signing_key_id)
        if key is None:
            raise SigningKeyUnusable("current signing key state is unavailable")
        signature_valid = self._signature_valid(stored.snapshot, key)
        facts = ControlFacts(
            signing_key_id=key.key_id,
            key_revision=key.key_revision,
            state=key.state,
            binding_control_revisions={
                str(entry.mapping_id): entry.binding_control_revision for entry in overlay.entries
            },
            trust_view_revision=max(
                (entry.trust_view_revision for entry in overlay.entries), default=0
            ),
            health_revision=max((entry.health_revision for entry in overlay.entries), default=0),
        )
        usable = signature_valid and key.state in (KeyState.ACTIVE, KeyState.RETIRING)
        handle = ViewHandle(
            head_epoch=head.head_epoch,
            snapshot_revision=head.snapshot_revision,
            snapshot_digest=head.snapshot_digest,
            overlay_revision=head.overlay_revision,
            overlay_digest=head.overlay_digest,
            basis_digest=head.basis_digest,
            signing_key_id=stored.snapshot.signing_key_id,
            signing_key_revision=stored.snapshot.signing_key_revision,
            key_state=key.state,
            control_facts_digest=control_facts_digest(facts),
            signature_valid=signature_valid,
            usable=usable,
        )
        return OpenedCapabilityView(handle=handle, snapshot=stored.snapshot, overlay=overlay)

    def resolve_mapping(
        self, view: OpenedCapabilityView, *, capability_kind: CapabilityKind, public_name: str
    ) -> CapabilityMapping:
        return resolve_mapping(
            view.snapshot, capability_kind=capability_kind, public_name=public_name
        )

    def resolve_mapping_by_id(
        self, view: OpenedCapabilityView, *, mapping_id: UUID
    ) -> CapabilityMapping:
        return resolve_mapping_by_id(view.snapshot, mapping_id=mapping_id)

    def _signature_valid(self, snapshot: CapabilitySnapshot, key: SigningKey) -> bool:
        try:
            self._signer.verify(
                snapshot.view_signature,
                snapshot=snapshot,
                key=key,
                now=self._clock.now(),
            )
        except SigningKeyUnusable:
            return False
        return True
