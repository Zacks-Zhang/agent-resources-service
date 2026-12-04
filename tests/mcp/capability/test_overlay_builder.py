"""overlay 构建器：缺失事实显式不可用，非法控制事实拒绝。"""

from __future__ import annotations

from datetime import datetime
from typing import Any, cast

import pytest
from capability_support import NOW, MappingSpec, make_mapping, make_snapshot

from ars.domains.mcp.domain.identity import OverlayBasis
from ars.domains.mcp.domain.overlay import AvailabilityReason
from ars.domains.mcp.domain.overlay_builder import (
    MappingControlFacts,
    OverlayRequest,
    build_overlay,
)

HEALTH_REVISION = 4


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
