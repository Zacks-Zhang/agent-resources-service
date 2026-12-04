"""请求级只读视图：同一 head 上加载 snapshot/overlay 并验签。"""

from __future__ import annotations

from dataclasses import dataclass, replace
from uuid import UUID

from ars.domains.mcp.application.errors import CapabilityViewUnavailable
from ars.domains.mcp.application.ports import (
    CapabilityViewRepository,
    SigningKeyRepository,
    StoredSnapshot,
)
from ars.domains.mcp.domain.catalog import (
    CapabilityKind,
    CapabilityMapping,
    CapabilitySnapshot,
)
from ars.domains.mcp.domain.errors import SigningKeyUnusable
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.identity import (
    ControlFacts,
    alias_map_digest,
    control_facts_digest,
    snapshot_digest,
)
from ars.domains.mcp.domain.keys import KeyState, SigningKey
from ars.domains.mcp.domain.overlay import (
    RouteAvailabilityOverlay,
    validate_overlay_completeness,
)
from ars.domains.mcp.domain.overlay_builder import overlay_digest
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


def verify_view_integrity(
    head: ViewHead | None,
    stored: StoredSnapshot,
    overlay: RouteAvailabilityOverlay,
) -> CapabilitySnapshot:
    """按加载的行重算全部摘要；任何不匹配都 fail closed。"""

    snapshot = stored.snapshot
    recomputed_snapshot = snapshot_digest(
        workspace_id=snapshot.workspace_id,
        schema_version=snapshot.schema_version,
        mappings=stored.mappings,
    )
    recomputed_alias = alias_map_digest(
        workspace_id=snapshot.workspace_id, entries=stored.alias_entries
    )
    recomputed_overlay = overlay_digest(
        snapshot.workspace_id, overlay.snapshot_revision, overlay.entries
    )
    if snapshot.snapshot_digest != recomputed_snapshot or (
        head is not None
        and head.snapshot_revision == snapshot.snapshot_revision
        and head.snapshot_digest != recomputed_snapshot
    ):
        raise CapabilityViewUnavailable("loaded snapshot rows do not match the signed digest")
    if snapshot.alias_map_digest != recomputed_alias:
        raise CapabilityViewUnavailable("loaded alias rows do not match the signed digest")
    validate_overlay_completeness(snapshot, overlay)
    if overlay.overlay_digest != recomputed_overlay:
        raise CapabilityViewUnavailable("loaded overlay rows do not match the overlay digest")
    if (
        head is not None
        and head.snapshot_revision == snapshot.snapshot_revision
        and head.overlay_revision == overlay.overlay_revision
        and (head.overlay_digest != recomputed_overlay or head.basis_digest != overlay.basis_digest)
    ):
        raise CapabilityViewUnavailable("loaded overlay does not match the published head")
    return replace(snapshot, snapshot_digest=recomputed_snapshot, alias_map_digest=recomputed_alias)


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
        snapshot = verify_view_integrity(head, stored, overlay)
        key = await self._keys.current_key(stored.snapshot.signing_key_id)
        if key is None:
            raise SigningKeyUnusable("current signing key state is unavailable")
        signature_valid = self._signature_valid(snapshot, key)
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
            snapshot_digest=snapshot.snapshot_digest,
            overlay_revision=head.overlay_revision,
            overlay_digest=head.overlay_digest,
            basis_digest=head.basis_digest,
            signing_key_id=snapshot.signing_key_id,
            signing_key_revision=snapshot.signing_key_revision,
            key_state=key.state,
            control_facts_digest=control_facts_digest(facts),
            signature_valid=signature_valid,
            usable=usable,
        )
        return OpenedCapabilityView(handle=handle, snapshot=snapshot, overlay=overlay)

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
