from __future__ import annotations

from dataclasses import replace
from typing import cast
from uuid import uuid4

import pytest
from capability_support import (
    NOW,
    MappingSpec,
    make_mapping,
    make_snapshot,
)

from ars.domains.mcp.domain.catalog import (
    AliasMapEntry,
    CapabilityKind,
    DiscoveredCapability,
    MappingMigration,
    SourceBinding,
    SourceType,
    validate_catalog,
)
from ars.domains.mcp.domain.errors import AliasConflict, SourceLocatorDuplicate

EFFECTIVE_REVISION = 2


def test_source_binding_rules() -> None:
    upstream = SourceBinding(
        binding_id="b1", binding_revision="1", source_type=SourceType.UPSTREAM_SERVER
    )
    facade = SourceBinding(
        binding_id="b2",
        binding_revision="2",
        source_type=SourceType.DOMAIN_FACADE,
        facade_contract_revision="contract-1",
    )
    assert (upstream.binding_id, facade.facade_contract_revision) == ("b1", "contract-1")
    with pytest.raises(ValueError, match="facade_contract_revision"):
        SourceBinding(binding_id="b2", binding_revision="2", source_type=SourceType.DOMAIN_FACADE)
    with pytest.raises(ValueError, match="source_type"):
        SourceBinding(
            binding_id="b1",
            binding_revision="1",
            source_type=cast("SourceType", "upstream"),
        )
    with pytest.raises(ValueError, match="must not declare"):
        SourceBinding(
            binding_id="b1",
            binding_revision="1",
            source_type=SourceType.UPSTREAM_SERVER,
            facade_contract_revision="contract-1",
        )


def test_discovered_capability_validation() -> None:
    capability = DiscoveredCapability(
        binding_id="b1",
        binding_revision="1",
        source_type=SourceType.UPSTREAM_SERVER,
        capability_kind=CapabilityKind.TOOL,
        original_locator="tool://a",
        descriptor={"name": "a"},
    )
    assert capability.descriptor == {"name": "a"}
    with pytest.raises(ValueError, match="binding_id"):
        replace(capability, binding_id="")
    with pytest.raises(ValueError, match="original_locator"):
        replace(capability, original_locator="")
    with pytest.raises(ValueError, match="descriptor"):
        replace(capability, descriptor=["name"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="capability_kind"):
        replace(capability, capability_kind=cast("CapabilityKind", "tool"))
    with pytest.raises(ValueError, match="source_type"):
        replace(capability, source_type=cast("SourceType", "upstream"))


def test_mapping_and_alias_validation() -> None:
    mapping = make_mapping()
    assert mapping.public_name == "alpha"
    with pytest.raises(ValueError, match="mapping_id"):
        replace(mapping, mapping_id="not-a-uuid")
    with pytest.raises(ValueError, match="binding_revision"):
        replace(mapping, binding_revision="")
    with pytest.raises(ValueError, match="descriptor_digest"):
        replace(mapping, descriptor_digest="md5:abc")
    with pytest.raises(ValueError, match="source_type"):
        replace(mapping, source_type=cast("SourceType", "upstream"))
    alias = AliasMapEntry(
        mapping_id=uuid4(),
        binding_id="b1",
        capability_kind=mapping.capability_kind,
        original_locator="tool://a",
        public_name="alpha",
    )
    assert alias.binding_id == "b1"
    with pytest.raises(ValueError, match="mapping_id"):
        replace(alias, mapping_id=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="public_name"):
        replace(alias, public_name="")
    with pytest.raises(ValueError, match="capability_kind"):
        replace(alias, capability_kind=cast("CapabilityKind", "tool"))


def test_mapping_migration_validation() -> None:
    migration = MappingMigration(
        from_mapping_id=uuid4(),
        to_mapping_id=uuid4(),
        reason="locator moved",
        approval_evidence="ticket-1",
        effective_snapshot_revision=EFFECTIVE_REVISION,
    )
    assert migration.effective_snapshot_revision == EFFECTIVE_REVISION
    with pytest.raises(ValueError, match="UUID"):
        replace(migration, from_mapping_id="x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="must differ"):
        replace(migration, to_mapping_id=migration.from_mapping_id)
    with pytest.raises(ValueError, match="reason"):
        replace(migration, reason="")
    with pytest.raises(ValueError, match="approval_evidence"):
        replace(migration, approval_evidence="")
    with pytest.raises(ValueError, match="effective_snapshot_revision"):
        replace(migration, effective_snapshot_revision=0)


def test_snapshot_validation() -> None:
    mapping = make_mapping()
    snapshot = make_snapshot([mapping])
    assert snapshot.mappings == (mapping,)
    with pytest.raises(ValueError, match="workspace_id"):
        replace(snapshot, workspace_id="bad id")
    with pytest.raises(ValueError, match="snapshot_revision"):
        replace(snapshot, snapshot_revision=0)
    with pytest.raises(ValueError, match="schema_version"):
        replace(snapshot, schema_version="1.0")
    for field in ("snapshot_digest", "alias_map_digest", "source_set_digest"):
        with pytest.raises(ValueError, match=field):
            replace(snapshot, **{field: "sha256:abc"})
    with pytest.raises(ValueError, match="signing_key_id"):
        replace(snapshot, signing_key_id="")
    with pytest.raises(ValueError, match="signing_key_revision"):
        replace(snapshot, signing_key_revision=0)
    with pytest.raises(ValueError, match="view_signature"):
        replace(snapshot, view_signature="")
    with pytest.raises(ValueError, match="created_at"):
        replace(snapshot, created_at=NOW.replace(tzinfo=None))
    with pytest.raises(ValueError, match="unique mapping_id"):
        replace(snapshot, mappings=(mapping, mapping))


def test_validate_catalog_allows_same_locator_across_bindings() -> None:
    first = make_mapping(MappingSpec(binding_id="b1", public_name="alpha"))
    second = make_mapping(MappingSpec(binding_id="b2", public_name="beta"))
    validate_catalog([first, second])


def test_validate_catalog_rejects_source_and_public_duplicates() -> None:
    source = make_mapping(MappingSpec(binding_id="b1", public_name="alpha"))
    duplicate_source = replace(source, mapping_id=uuid4(), public_name="beta")
    with pytest.raises(SourceLocatorDuplicate):
        validate_catalog([source, duplicate_source])
    duplicate_alias = make_mapping(
        MappingSpec(binding_id="b2", original_locator="tool://other", public_name="alpha")
    )
    with pytest.raises(AliasConflict):
        validate_catalog([source, duplicate_alias])


def test_snapshot_accepts_empty_catalog() -> None:
    snapshot = make_snapshot([])
    assert snapshot.mappings == ()
    validate_catalog([])
    assert snapshot.snapshot_digest.startswith("sha256:")
    assert snapshot.alias_map_digest.startswith("sha256:")
