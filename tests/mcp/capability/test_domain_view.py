from __future__ import annotations

from dataclasses import replace
from typing import cast
from uuid import uuid4

import pytest
from capability_support import NOW, make_mapping, make_snapshot

from ars.domains.mcp.domain.catalog import CapabilityKind
from ars.domains.mcp.domain.errors import MappingNotFound
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.identity import ControlFacts, digest_payload
from ars.domains.mcp.domain.keys import KeyState
from ars.domains.mcp.domain.view import ViewHandle, resolve_mapping, resolve_mapping_by_id

BASIS = digest_payload({"basis": 1})
OVERLAY = digest_payload({"overlay": 1})


def make_head(snapshot, *, epoch: int = 1, overlay_revision: int = 1) -> ViewHead:
    return ViewHead(
        workspace_id=snapshot.workspace_id,
        head_epoch=epoch,
        snapshot_revision=snapshot.snapshot_revision,
        snapshot_digest=snapshot.snapshot_digest,
        overlay_revision=overlay_revision,
        overlay_digest=OVERLAY,
        basis_digest=BASIS,
        updated_at=NOW,
        updated_by="admin",
    )


def make_handle(*, state=KeyState.ACTIVE, signature_valid=True, usable=True) -> ViewHandle:
    return ViewHandle(
        head_epoch=1,
        snapshot_revision=1,
        snapshot_digest=digest_payload({"snapshot": 1}),
        overlay_revision=1,
        overlay_digest=OVERLAY,
        basis_digest=BASIS,
        signing_key_id="key-1",
        signing_key_revision=1,
        key_state=state,
        control_facts_digest=digest_payload({"facts": 1}),
        signature_valid=signature_valid,
        usable=usable,
    )


def test_view_head_validation() -> None:
    head = make_head(make_snapshot([make_mapping()]))
    assert head.head_epoch == 1
    with pytest.raises(ValueError, match="workspace_id"):
        replace(head, workspace_id="bad id")
    with pytest.raises(ValueError, match="head_epoch"):
        replace(head, head_epoch=0)
    with pytest.raises(ValueError, match="snapshot_revision"):
        replace(head, snapshot_revision=0)
    with pytest.raises(ValueError, match="snapshot_digest"):
        replace(head, snapshot_digest="sha256:x")
    with pytest.raises(ValueError, match="overlay_revision"):
        replace(head, overlay_revision=0)
    with pytest.raises(ValueError, match="overlay_digest"):
        replace(head, overlay_digest="sha256:x")
    with pytest.raises(ValueError, match="basis_digest"):
        replace(head, basis_digest="sha256:x")
    with pytest.raises(ValueError, match="updated_at"):
        replace(head, updated_at=NOW.replace(tzinfo=None))
    with pytest.raises(ValueError, match="updated_by"):
        replace(head, updated_by="")


def test_view_handle_enforces_usable_invariant() -> None:
    assert make_handle().usable
    assert not make_handle(signature_valid=False, usable=False).usable
    assert not make_handle(state=KeyState.REVOKED, usable=False).usable
    with pytest.raises(ValueError, match="usable"):
        make_handle(usable=False)
    with pytest.raises(ValueError, match="usable"):
        make_handle(state=KeyState.REVOKED)
    with pytest.raises(ValueError, match="booleans"):
        make_handle(signature_valid=cast(bool, "yes"), usable=True)
    with pytest.raises(ValueError, match="snapshot_digest"):
        replace(make_handle(), snapshot_digest="sha256:x")
    with pytest.raises(ValueError, match="control_facts_digest"):
        replace(make_handle(), control_facts_digest="sha256:x")


def test_view_handle_from_facts() -> None:
    mapping = make_mapping()
    snapshot = make_snapshot([mapping])
    head = make_head(snapshot)
    facts = ControlFacts(
        signing_key_id="key-1",
        key_revision=1,
        state=KeyState.ACTIVE,
        binding_control_revisions={"binding-1": 1},
        trust_view_revision=1,
        health_revision=1,
    )
    handle = ViewHandle.from_facts(head=head, snapshot=snapshot, facts=facts)
    assert handle.usable
    assert handle.control_facts_digest == handle.control_facts_digest
    rotated = replace(facts, key_revision=2)
    assert not ViewHandle.from_facts(head=head, snapshot=snapshot, facts=rotated).usable
    revoked = replace(facts, state=KeyState.REVOKED)
    assert not ViewHandle.from_facts(head=head, snapshot=snapshot, facts=revoked).usable
    with pytest.raises(ValueError, match="does not reference"):
        ViewHandle.from_facts(
            head=replace(head, snapshot_revision=2), snapshot=snapshot, facts=facts
        )
    with pytest.raises(ValueError, match="digest does not match"):
        ViewHandle.from_facts(
            head=replace(head, snapshot_digest=BASIS), snapshot=snapshot, facts=facts
        )


def test_resolve_mapping_forward_and_reverse() -> None:
    mapping = make_mapping()
    snapshot = make_snapshot([mapping])
    assert (
        resolve_mapping(snapshot, capability_kind=CapabilityKind.TOOL, public_name="alpha")
        == mapping
    )
    assert resolve_mapping_by_id(snapshot, mapping_id=mapping.mapping_id) == mapping
    with pytest.raises(MappingNotFound):
        resolve_mapping(snapshot, capability_kind=CapabilityKind.TOOL, public_name="missing")
    with pytest.raises(MappingNotFound):
        resolve_mapping(snapshot, capability_kind=CapabilityKind.RESOURCE, public_name="alpha")
    with pytest.raises(MappingNotFound):
        resolve_mapping_by_id(snapshot, mapping_id=uuid4())
