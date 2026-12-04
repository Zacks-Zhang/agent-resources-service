from __future__ import annotations

from collections.abc import Mapping
from typing import cast

import pytest
from capability_support import MappingSpec, alias_entries, make_mapping

from ars.domains.mcp.domain.catalog import CapabilityKind, SourceBinding, SourceType
from ars.domains.mcp.domain.identity import (
    ControlFacts,
    OverlayBasis,
    alias_map_digest,
    control_facts_digest,
    descriptor_digest,
    digest_payload,
    mapping_id,
    overlay_basis_digest,
    snapshot_digest,
    source_set_digest,
    workspace_namespace,
)
from ars.domains.mcp.domain.keys import KeyState


def make_id(
    *,
    workspace_id: str = "ws-1",
    source_type: SourceType = SourceType.UPSTREAM_SERVER,
    binding_id: str = "binding-1",
    capability_kind: CapabilityKind = CapabilityKind.TOOL,
    original_locator: str = "tool://alpha",
) -> object:
    return mapping_id(
        workspace_id=workspace_id,
        source_type=source_type,
        binding_id=binding_id,
        capability_kind=capability_kind,
        original_locator=original_locator,
    )


def test_workspace_namespace_is_stable_and_workspace_scoped() -> None:
    assert workspace_namespace("ws-1") == workspace_namespace("ws-1")
    assert workspace_namespace("ws-1") != workspace_namespace("ws-2")
    with pytest.raises(ValueError, match="workspace_id"):
        workspace_namespace("bad id")


def test_mapping_id_ignores_revisions_and_aliases() -> None:
    assert make_id() == make_id()
    assert make_id() == make_id(binding_id="binding-1")
    assert make_id() != make_id(original_locator="tool://beta")
    assert make_id() != make_id(binding_id="binding-2")
    assert make_id() != make_id(workspace_id="ws-2")
    assert make_id() != make_id(capability_kind=CapabilityKind.RESOURCE)


def test_mapping_id_validates_inputs() -> None:
    with pytest.raises(ValueError, match="workspace_id"):
        make_id(workspace_id="bad id")
    with pytest.raises(ValueError, match="binding_id"):
        make_id(binding_id="")
    with pytest.raises(ValueError, match="original_locator"):
        make_id(original_locator="")


def test_descriptor_digest_is_canonical() -> None:
    assert descriptor_digest({"b": 2, "a": 1}) == descriptor_digest({"a": 1, "b": 2})
    with pytest.raises(ValueError, match="descriptor"):
        descriptor_digest(cast("Mapping[str, object]", ["name"]))


def test_snapshot_digest_is_order_independent_and_content_sensitive() -> None:
    first = make_mapping(MappingSpec(original_locator="tool://a", public_name="a"))
    second = make_mapping(MappingSpec(original_locator="tool://b", public_name="b"))
    kwargs = {"workspace_id": "ws-1", "schema_version": "1.0.0"}
    assert snapshot_digest(mappings=[first, second], **kwargs) == snapshot_digest(
        mappings=[second, first], **kwargs
    )
    assert snapshot_digest(mappings=[first], **kwargs) != snapshot_digest(
        mappings=[second], **kwargs
    )
    with pytest.raises(ValueError, match="workspace_id"):
        snapshot_digest(mappings=[first], workspace_id="bad id", schema_version="1.0.0")


def test_alias_map_digest_is_order_independent() -> None:
    first = make_mapping(MappingSpec(original_locator="tool://a", public_name="a"))
    second = make_mapping(MappingSpec(original_locator="tool://b", public_name="b"))
    entries = alias_entries([first, second])
    assert alias_map_digest(workspace_id="ws-1", entries=entries) == alias_map_digest(
        workspace_id="ws-1", entries=list(reversed(entries))
    )
    with pytest.raises(ValueError, match="workspace_id"):
        alias_map_digest(workspace_id="bad id", entries=entries)


def test_source_set_digest_covers_bindings_and_config_revisions() -> None:
    binding = SourceBinding(
        binding_id="b1", binding_revision="1", source_type=SourceType.UPSTREAM_SERVER
    )
    rotated = SourceBinding(
        binding_id="b1", binding_revision="2", source_type=SourceType.UPSTREAM_SERVER
    )

    def ssd(
        *,
        bindings: list[SourceBinding],
        exposure: int = 1,
        alias: int = 1,
        workspace_id: str = "ws-1",
    ) -> str:
        return source_set_digest(
            workspace_id=workspace_id,
            bindings=bindings,
            exposure_config_revision=exposure,
            alias_config_revision=alias,
        )

    assert ssd(bindings=[binding]) == ssd(bindings=[binding])
    assert ssd(bindings=[binding]) != ssd(bindings=[rotated])
    assert ssd(bindings=[binding]) != ssd(bindings=[binding], exposure=2)
    assert ssd(bindings=[binding]) != ssd(bindings=[binding], alias=2)
    with pytest.raises(ValueError, match="exposure_config_revision"):
        ssd(bindings=[binding], exposure=-1)
    with pytest.raises(ValueError, match="alias_config_revision"):
        ssd(bindings=[binding], alias=-1)
    with pytest.raises(ValueError, match="workspace_id"):
        ssd(bindings=[binding], workspace_id="bad id")


def test_overlay_basis_validation_and_digest() -> None:
    basis = OverlayBasis(
        binding_control_revisions={"b1": 2}, trust_view_revision=3, health_revision=4
    )
    assert overlay_basis_digest(basis) == overlay_basis_digest(basis)
    assert overlay_basis_digest(basis) != overlay_basis_digest(
        OverlayBasis(binding_control_revisions={"b1": 3}, trust_view_revision=3, health_revision=4)
    )
    for revisions in ({"b1": True}, {"b1": "2"}, {"b1": -1}):
        with pytest.raises(ValueError, match="non-negative integers"):
            OverlayBasis(
                binding_control_revisions=cast("Mapping[str, int]", revisions),
                trust_view_revision=1,
                health_revision=1,
            )
    with pytest.raises(ValueError, match="trust_view_revision"):
        OverlayBasis(binding_control_revisions={}, trust_view_revision=-1, health_revision=1)
    with pytest.raises(ValueError, match="health_revision"):
        OverlayBasis(binding_control_revisions={}, trust_view_revision=1, health_revision=-1)


def test_control_facts_validation_and_digest() -> None:
    facts = ControlFacts(
        signing_key_id="key-1",
        key_revision=1,
        state=KeyState.ACTIVE,
        binding_control_revisions={"b1": 2},
        trust_view_revision=3,
        health_revision=4,
    )
    assert control_facts_digest(facts) == control_facts_digest(facts)
    assert control_facts_digest(facts) != control_facts_digest(
        ControlFacts(
            signing_key_id="key-1",
            key_revision=2,
            state=KeyState.ACTIVE,
            binding_control_revisions={"b1": 2},
            trust_view_revision=3,
            health_revision=4,
        )
    )
    assert control_facts_digest(facts) != control_facts_digest(
        ControlFacts(
            signing_key_id="key-1",
            key_revision=1,
            state=KeyState.REVOKED,
            binding_control_revisions={"b1": 2},
            trust_view_revision=3,
            health_revision=4,
        )
    )
    with pytest.raises(ValueError, match="signing_key_id"):
        ControlFacts(
            signing_key_id="",
            key_revision=1,
            state=KeyState.ACTIVE,
            binding_control_revisions={},
            trust_view_revision=1,
            health_revision=1,
        )
    with pytest.raises(ValueError, match="key_revision"):
        ControlFacts(
            signing_key_id="key-1",
            key_revision=0,
            state=KeyState.ACTIVE,
            binding_control_revisions={},
            trust_view_revision=1,
            health_revision=1,
        )
    with pytest.raises(ValueError, match="binding_control_revisions"):
        ControlFacts(
            signing_key_id="key-1",
            key_revision=1,
            state=KeyState.ACTIVE,
            binding_control_revisions={"b1": -1},
            trust_view_revision=1,
            health_revision=1,
        )
    with pytest.raises(ValueError, match="trust_view_revision"):
        ControlFacts(
            signing_key_id="key-1",
            key_revision=1,
            state=KeyState.ACTIVE,
            binding_control_revisions={},
            trust_view_revision=-1,
            health_revision=1,
        )
    with pytest.raises(ValueError, match="health_revision"):
        ControlFacts(
            signing_key_id="key-1",
            key_revision=1,
            state=KeyState.ACTIVE,
            binding_control_revisions={},
            trust_view_revision=1,
            health_revision=-1,
        )


def test_digest_payload_hashes_canonical_bytes() -> None:
    assert digest_payload({"a": 1, "b": [2, 3]}) == digest_payload({"b": [2, 3], "a": 1})
    assert digest_payload({"a": 1}).startswith("sha256:")
    with pytest.raises(TypeError):
        digest_payload({"a": {1, 2}})
