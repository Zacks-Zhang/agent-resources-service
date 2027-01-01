from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from uuid import uuid4

import pytest
from mcp.capability.capability_support import (
    NOW,
    alias_entries,
    key_pair,
    make_entry,
    make_mapping,
    make_snapshot,
)

from ars.domains.mcp.application.errors import CapabilityViewUnavailable
from ars.domains.mcp.application.ports import StoredSnapshot
from ars.domains.mcp.application.view_service import (
    CapabilityViewService,
    OpenedCapabilityView,
)
from ars.domains.mcp.domain.catalog import CapabilityKind, CapabilitySnapshot
from ars.domains.mcp.domain.errors import MappingNotFound, SigningKeyUnusable
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.identity import ControlFacts, control_facts_digest
from ars.domains.mcp.domain.keys import KeyState, SigningKey
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.overlay_builder import overlay_digest
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import JwsSnapshotSigner, envelope_payload
from ars.domains.mcp.domain.view import ViewHandle

SCOPE = CallerScope(tenant_id="tenant-1", caller_id="caller-1", workspace_id="ws-1")
DIGEST_D = "sha256:" + "d" * 64
DIGEST_E = "sha256:" + "e" * 64


class FixedClock:
    def now(self):
        return NOW


class FakeViews:
    def __init__(
        self,
        *,
        head: ViewHead | None,
        snapshot=None,
        overlay=None,
    ) -> None:
        self.head = head
        self.snapshot = snapshot
        self.overlay = overlay

    async def load_head(self, scope):
        return self.head

    async def load_snapshot(self, scope, snapshot_revision: int):
        if self.snapshot is None:
            return None
        return StoredSnapshot(
            snapshot=self.snapshot,
            mappings=self.snapshot.mappings,
            alias_entries=tuple(alias_entries(self.snapshot.mappings)),
            migrations=(),
        )

    async def load_overlay(self, scope, snapshot_revision: int, overlay_revision: int):
        return self.overlay

    async def publish_snapshot(self, scope, *, publication):
        raise AssertionError("not used")

    async def publish_overlay(self, scope, *, publication):
        raise AssertionError("not used")


class FakeKeys:
    def __init__(self, key: SigningKey | None) -> None:
        self.key = key

    async def current_key(self, key_id: str):
        return self.key

    async def active_key(self, *, now: datetime):
        del now
        return self.key

    async def append_key(self, key, event, *, previous):
        raise AssertionError("not used")

    async def replay(self, key_id: str, *, after_revision: int, limit: int):
        return ()


def _signed_view(
    *, state: KeyState = KeyState.ACTIVE, revision: int = 1, sign_revision: int = 1
) -> tuple[SigningKey, CapabilitySnapshot, ViewHead, RouteAvailabilityOverlay]:
    private, public = key_pair()
    key = SigningKey(
        key_id="key-1",
        key_revision=sign_revision,
        public_key_jwk=dict(public),
        state=KeyState.ACTIVE,
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=1),
    )
    mapping = make_mapping()
    snapshot = make_snapshot([mapping], spec=None)
    unsigned = replace(snapshot, signing_key_revision=sign_revision, view_signature="pending")
    signature = JwsSnapshotSigner().sign(
        envelope_payload(unsigned),
        key_id="key-1",
        key_revision=sign_revision,
        private_jwk=dict(private),
    )
    signed = replace(unsigned, view_signature=signature)
    if state is not KeyState.ACTIVE:
        key = replace(
            key,
            key_revision=sign_revision + 1,
            state=state,
            retire_at=NOW if state is KeyState.RETIRING else None,
            revocation_id="rev-1" if state is KeyState.REVOKED else None,
            revocation_reason="revoked" if state is KeyState.REVOKED else None,
            supersedes_revision=sign_revision,
        )
    elif revision != sign_revision:
        key = replace(key, key_revision=revision)
    entry = make_entry(mapping)
    digest = overlay_digest("ws-1", 1, (entry,))
    overlay = RouteAvailabilityOverlay(
        workspace_id="ws-1",
        snapshot_revision=1,
        overlay_revision=1,
        overlay_digest=digest,
        basis_digest=DIGEST_E,
        mapping_count=1,
        entries=(entry,),
        created_at=NOW,
    )
    head = ViewHead(
        workspace_id="ws-1",
        head_epoch=1,
        snapshot_revision=1,
        snapshot_digest=signed.snapshot_digest,
        overlay_revision=1,
        overlay_digest=digest,
        basis_digest=DIGEST_E,
        updated_at=NOW,
        updated_by="admin",
    )
    return key, signed, head, overlay


def _service(views: FakeViews, key: SigningKey | None) -> CapabilityViewService:
    return CapabilityViewService(
        views=views,
        keys=FakeKeys(key),
        signer=JwsSnapshotSigner(),
        clock=FixedClock(),
    )


@pytest.mark.asyncio
async def test_open_view_returns_a_usable_handle_with_control_facts() -> None:
    key, snapshot, head, overlay = _signed_view()
    service = _service(FakeViews(head=head, snapshot=snapshot, overlay=overlay), key)

    view = await service.open_capability_view(SCOPE)

    assert view.handle.usable is True
    assert view.handle.signature_valid is True
    assert view.handle.key_state is KeyState.ACTIVE
    facts = ControlFacts(
        signing_key_id="key-1",
        key_revision=1,
        state=KeyState.ACTIVE,
        binding_control_revisions={str(snapshot.mappings[0].mapping_id): 1},
        trust_view_revision=1,
        health_revision=1,
    )
    assert view.handle.control_facts_digest == control_facts_digest(facts)
    assert view.overlay == overlay


@pytest.mark.asyncio
async def test_retiring_key_still_verifies_an_existing_snapshot() -> None:
    key, snapshot, head, overlay = _signed_view(state=KeyState.RETIRING)
    service = _service(FakeViews(head=head, snapshot=snapshot, overlay=overlay), key)

    view = await service.open_capability_view(SCOPE)

    assert view.handle.usable is True
    assert view.handle.key_state is KeyState.RETIRING


@pytest.mark.asyncio
async def test_revoked_key_makes_the_view_unusable() -> None:
    key, snapshot, head, overlay = _signed_view(state=KeyState.REVOKED)
    service = _service(FakeViews(head=head, snapshot=snapshot, overlay=overlay), key)

    view = await service.open_capability_view(SCOPE)

    assert view.handle.usable is False
    assert view.handle.signature_valid is False
    assert view.handle.key_state is KeyState.REVOKED


@pytest.mark.asyncio
async def test_superseded_key_revision_makes_the_view_unusable() -> None:
    key, snapshot, head, overlay = _signed_view(revision=2, sign_revision=1)
    service = _service(FakeViews(head=head, snapshot=snapshot, overlay=overlay), key)

    view = await service.open_capability_view(SCOPE)

    assert view.handle.usable is False


@pytest.mark.asyncio
async def test_missing_key_fails_closed() -> None:
    _, snapshot, head, overlay = _signed_view()
    service = _service(FakeViews(head=head, snapshot=snapshot, overlay=overlay), None)

    with pytest.raises(SigningKeyUnusable):
        await service.open_capability_view(SCOPE)


@pytest.mark.asyncio
async def test_missing_head_snapshot_or_overlay_is_unavailable() -> None:
    key, snapshot, head, overlay = _signed_view()
    with pytest.raises(CapabilityViewUnavailable):
        await _service(FakeViews(head=None), key).open_capability_view(SCOPE)
    with pytest.raises(CapabilityViewUnavailable):
        await _service(
            FakeViews(head=head, snapshot=None, overlay=overlay), key
        ).open_capability_view(SCOPE)
    with pytest.raises(CapabilityViewUnavailable):
        await _service(
            FakeViews(head=head, snapshot=snapshot, overlay=None), key
        ).open_capability_view(SCOPE)


@pytest.mark.asyncio
async def test_resolve_mapping_supports_forward_and_reverse_lookup() -> None:
    key, snapshot, head, overlay = _signed_view()
    service = _service(FakeViews(head=head, snapshot=snapshot, overlay=overlay), key)
    view = await service.open_capability_view(SCOPE)
    mapping = snapshot.mappings[0]

    assert (
        service.resolve_mapping(
            view, capability_kind=CapabilityKind.TOOL, public_name=mapping.public_name
        )
        == mapping
    )
    assert service.resolve_mapping_by_id(view, mapping_id=mapping.mapping_id) == mapping

    with pytest.raises(MappingNotFound):
        service.resolve_mapping(view, capability_kind=CapabilityKind.TOOL, public_name="missing")
    with pytest.raises(MappingNotFound):
        service.resolve_mapping_by_id(view, mapping_id=uuid4())


def test_opened_view_rejects_a_mismatched_handle() -> None:
    key, snapshot, head, overlay = _signed_view()
    assert key is not None and head is not None
    handle = ViewHandle(
        head_epoch=1,
        snapshot_revision=2,
        snapshot_digest=snapshot.snapshot_digest,
        overlay_revision=1,
        overlay_digest=DIGEST_D,
        basis_digest=DIGEST_E,
        signing_key_id="key-1",
        signing_key_revision=1,
        key_state=KeyState.ACTIVE,
        control_facts_digest=DIGEST_D,
        signature_valid=True,
        usable=True,
    )

    with pytest.raises(CapabilityViewUnavailable):
        OpenedCapabilityView(handle=handle, snapshot=snapshot, overlay=overlay)
