from __future__ import annotations

from dataclasses import replace
from typing import cast
from uuid import uuid4

import pytest
from capability_support import NOW, MappingSpec, make_entry, make_mapping, make_snapshot

from ars.domains.mcp.domain.errors import OverlayIncomplete
from ars.domains.mcp.domain.identity import digest_payload
from ars.domains.mcp.domain.overlay import (
    AvailabilityReason,
    RouteAvailabilityOverlay,
    validate_overlay_completeness,
)


def make_overlay(entries: tuple, *, revision: int = 1, snapshot=None) -> RouteAvailabilityOverlay:
    resolved = snapshot or make_snapshot([make_mapping()])
    return RouteAvailabilityOverlay(
        workspace_id=resolved.workspace_id,
        snapshot_revision=resolved.snapshot_revision,
        overlay_revision=revision,
        overlay_digest=digest_payload({"entries": [str(entry.mapping_id) for entry in entries]}),
        basis_digest=digest_payload({"basis": revision}),
        mapping_count=len(entries),
        entries=tuple(entries),
        created_at=NOW,
    )


def test_entry_requires_reason_only_when_unavailable() -> None:
    mapping = make_mapping()
    available = make_entry(mapping)
    assert available.available
    with pytest.raises(ValueError, match="must not carry"):
        replace(available, available=True, reason=AvailabilityReason.UNBOUND)
    with pytest.raises(ValueError, match="require a reason"):
        replace(available, available=False, reason=None)
    unavailable = replace(available, available=False, reason=AvailabilityReason.DISABLED)
    assert unavailable.reason is AvailabilityReason.DISABLED
    assert unavailable.retry_after is None


def test_entry_validates_identity_revisions_and_times() -> None:
    entry = make_entry(make_mapping())
    with pytest.raises(ValueError, match="mapping_id"):
        replace(entry, mapping_id="x")
    with pytest.raises(ValueError, match="available"):
        replace(entry, available=cast(bool, 1))
    for field in ("binding_control_revision", "trust_view_revision", "health_revision"):
        with pytest.raises(ValueError, match=field):
            replace(entry, **{field: -1})
    with pytest.raises(ValueError, match="observed_at"):
        replace(entry, observed_at=NOW.replace(tzinfo=None))
    with pytest.raises(ValueError, match="retry_after"):
        replace(entry, retry_after=NOW.replace(tzinfo=None))
    assert replace(entry, retry_after=NOW).retry_after == NOW


def test_overlay_validates_counts_and_identity() -> None:
    mapping = make_mapping()
    snapshot = make_snapshot([mapping])
    overlay = make_overlay((make_entry(mapping),), snapshot=snapshot)
    assert overlay.mapping_count == 1
    with pytest.raises(ValueError, match="workspace_id"):
        replace(overlay, workspace_id="bad id")
    with pytest.raises(ValueError, match="snapshot_revision"):
        replace(overlay, snapshot_revision=0)
    with pytest.raises(ValueError, match="overlay_revision"):
        replace(overlay, overlay_revision=0)
    with pytest.raises(ValueError, match="overlay_digest"):
        replace(overlay, overlay_digest="sha256:bad")
    with pytest.raises(ValueError, match="basis_digest"):
        replace(overlay, basis_digest="sha256:bad")
    with pytest.raises(ValueError, match="created_at"):
        replace(overlay, created_at=NOW.replace(tzinfo=None))
    with pytest.raises(OverlayIncomplete, match="mapping_count"):
        replace(overlay, mapping_count=2)
    with pytest.raises(OverlayIncomplete, match="duplicate"):
        replace(overlay, entries=overlay.entries + overlay.entries, mapping_count=2)


def test_overlay_requires_at_least_one_mapping() -> None:
    with pytest.raises(OverlayIncomplete, match="mapping_count"):
        replace(make_overlay(()), mapping_count=1)


def test_validate_overlay_completeness_rejects_binding_and_set_drift() -> None:
    mapping = make_mapping()
    snapshot = make_snapshot([mapping])
    overlay = make_overlay((make_entry(mapping),), snapshot=snapshot)
    validate_overlay_completeness(snapshot, overlay)
    with pytest.raises(OverlayIncomplete, match="not bound"):
        validate_overlay_completeness(snapshot, replace(overlay, workspace_id="ws-2"))
    with pytest.raises(OverlayIncomplete, match="not bound"):
        validate_overlay_completeness(snapshot, replace(overlay, snapshot_revision=2))
    with pytest.raises(OverlayIncomplete, match="duplicate"):
        validate_overlay_completeness(
            snapshot, replace(overlay, entries=overlay.entries + overlay.entries, mapping_count=2)
        )
    with pytest.raises(OverlayIncomplete, match="mapping_count"):
        validate_overlay_completeness(
            make_snapshot(
                [mapping, make_mapping(MappingSpec(original_locator="tool://b", public_name="b"))]
            ),
            make_overlay((make_entry(mapping),), snapshot=snapshot),
        )
    other = make_entry(
        make_mapping(MappingSpec(original_locator="tool://other", public_name="other"))
    )
    with pytest.raises(OverlayIncomplete, match="mapping set"):
        validate_overlay_completeness(snapshot, make_overlay((other,), snapshot=snapshot))
    extra_mapping = make_mapping(MappingSpec(original_locator="tool://extra", public_name="extra"))
    validate_overlay_completeness(
        make_snapshot([mapping, extra_mapping]),
        make_overlay((make_entry(mapping), make_entry(extra_mapping))),
    )
    assert uuid4() != mapping.mapping_id
