"""overlay 构建器：缺失事实显式不可用，非法控制事实拒绝。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any, cast

import pytest
from capability_support import NOW, MappingSpec, make_mapping, make_snapshot

from ars.domains.mcp.domain.identity import OverlayBasis
from ars.domains.mcp.domain.overlay import AvailabilityReason
from ars.domains.mcp.domain.overlay_builder import (
    MappingControlFacts,
    OverlayRequest,
    build_overlay,
    overlay_digest,
)

HEALTH_REVISION = 4
INSTANT = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
INSTANT_PLUS_8 = INSTANT.astimezone(timezone(timedelta(hours=8)))
RETRY_AFTER = datetime(2026, 12, 5, 13, 0, tzinfo=UTC)
RETRY_AFTER_PLUS_8 = RETRY_AFTER.astimezone(timezone(timedelta(hours=8)))


def _basis() -> OverlayBasis:
    return OverlayBasis(
        binding_control_revisions={"binding-1": 1}, trust_view_revision=1, health_revision=1
    )


def test_missing_facts_are_explicitly_unavailable() -> None:
    snapshot = make_snapshot([make_mapping(MappingSpec())])
    overlay = build_overlay(
        OverlayRequest(
            workspace_id="ws-1",
            snapshot_revision=1,
            mappings=snapshot.mappings,
            facts={},
            basis=_basis(),
            now=NOW,
        )
    )
    assert overlay.mapping_count == 1
    entry = overlay.entries[0]
    assert entry.available is False
    assert entry.reason is AvailabilityReason.STATE_UNKNOWN
    assert entry.binding_control_revision == 0


def test_empty_catalog_builds_a_complete_empty_overlay() -> None:
    overlay = build_overlay(
        OverlayRequest(
            workspace_id="ws-1",
            snapshot_revision=1,
            mappings=(),
            facts={},
            basis=_basis(),
            now=NOW,
        )
    )
    assert overlay.mapping_count == 0
    assert overlay.entries == ()


def test_supplied_facts_produce_available_rows() -> None:
    mapping = make_mapping(MappingSpec())
    facts = {
        str(mapping.mapping_id): MappingControlFacts(
            available=True,
            reason=AvailabilityReason.UNBOUND,
            binding_control_revision=2,
            trust_view_revision=3,
            health_revision=4,
            observed_at=NOW,
        )
    }
    overlay = build_overlay(
        OverlayRequest(
            workspace_id="ws-1",
            snapshot_revision=1,
            mappings=(mapping,),
            facts=facts,
            basis=_basis(),
            now=NOW,
        )
    )
    entry = overlay.entries[0]
    assert entry.available is True
    assert entry.reason is None
    assert (entry.binding_control_revision, entry.trust_view_revision) == (2, 3)
    assert entry.health_revision == HEALTH_REVISION


def _facts(*, observed_at: datetime, retry_after: datetime | None = None) -> MappingControlFacts:
    return MappingControlFacts(
        available=False,
        reason=AvailabilityReason.UPSTREAM_UNAVAILABLE,
        binding_control_revision=2,
        trust_view_revision=3,
        health_revision=4,
        observed_at=observed_at,
        retry_after=retry_after,
    )


def _overlay_for(mapping, facts: MappingControlFacts):
    return build_overlay(
        OverlayRequest(
            workspace_id="ws-1",
            snapshot_revision=1,
            mappings=(mapping,),
            facts={str(mapping.mapping_id): facts},
            basis=_basis(),
            now=INSTANT,
        )
    )


def test_overlay_digest_normalizes_offsets_to_utc() -> None:
    mapping = make_mapping(MappingSpec())
    utc_overlay = _overlay_for(mapping, _facts(observed_at=INSTANT, retry_after=RETRY_AFTER))
    offset_overlay = _overlay_for(
        mapping, _facts(observed_at=INSTANT_PLUS_8, retry_after=RETRY_AFTER_PLUS_8)
    )
    assert offset_overlay.overlay_digest == utc_overlay.overlay_digest
    assert overlay_digest("ws-1", 1, utc_overlay.entries) == overlay_digest(
        "ws-1", 1, offset_overlay.entries
    )


def test_overlay_digest_changes_when_instant_changes() -> None:
    mapping = make_mapping(MappingSpec())
    base = _overlay_for(mapping, _facts(observed_at=INSTANT, retry_after=RETRY_AFTER))
    observed_later = _overlay_for(
        mapping,
        _facts(observed_at=INSTANT + timedelta(microseconds=1), retry_after=RETRY_AFTER),
    )
    retry_later = _overlay_for(
        mapping,
        _facts(observed_at=INSTANT, retry_after=RETRY_AFTER + timedelta(microseconds=1)),
    )
    assert observed_later.overlay_digest != base.overlay_digest
    assert retry_later.overlay_digest != base.overlay_digest


@pytest.mark.parametrize(
    "changes",
    [
        {"available": "yes"},
        {"reason": "unbound"},
        {"binding_control_revision": -1},
        {"trust_view_revision": -1},
        {"health_revision": -1},
        {"observed_at": datetime(2026, 12, 5, 12, 0)},
        {"retry_after": datetime(2026, 12, 5, 13, 0)},
    ],
)
def test_invalid_control_facts_are_rejected(changes: dict[str, object]) -> None:
    values: dict[str, object] = {
        "available": True,
        "reason": AvailabilityReason.UNBOUND,
        "binding_control_revision": 1,
        "trust_view_revision": 1,
        "health_revision": 1,
        "observed_at": NOW,
    }
    values.update(changes)
    with pytest.raises((TypeError, ValueError)):
        MappingControlFacts(**cast(dict[str, Any], values))
