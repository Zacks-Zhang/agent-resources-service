"""MCP 控制面领域测试的共享构造器。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from joserfc import jwk

from ars.domains.mcp.domain.catalog import (
    AliasMapEntry,
    CapabilityKind,
    CapabilityMapping,
    CapabilitySnapshot,
    SourceType,
)
from ars.domains.mcp.domain.identity import (
    alias_map_digest,
    descriptor_digest,
    mapping_id,
    snapshot_digest,
)
from ars.domains.mcp.domain.keys import KeyState, SigningKey
from ars.domains.mcp.domain.overlay import AvailabilityReason, RouteAvailabilityEntry

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64
SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True, slots=True)
class MappingSpec:
    workspace_id: str = "ws-1"
    binding_id: str = "binding-1"
    binding_revision: str = "1"
    source_type: SourceType = SourceType.UPSTREAM_SERVER
    capability_kind: CapabilityKind = CapabilityKind.TOOL
    original_locator: str = "tool://alpha"
    public_name: str = "alpha"
    descriptor: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class KeySpec:
    state: KeyState = KeyState.ACTIVE
    revision: int = 1
    key_id: str = "key-1"
    public_jwk: Mapping[str, object] | None = None
    retire_at: datetime | None = None
    revocation_id: str | None = None
    supersedes_revision: int | None = None


@dataclass(frozen=True, slots=True)
class SnapshotSpec:
    workspace_id: str = "ws-1"
    revision: int = 1
    signing_key_id: str = "key-1"
    signing_key_revision: int = 1
    signature: str = "signature"


def key_pair() -> tuple[dict[str, str], dict[str, str]]:
    key = jwk.generate_key("OKP", "Ed25519")
    private = cast(dict[str, str], key.as_dict(private=True))
    public = cast(dict[str, str], key.as_dict(private=False))
    return private, public


def make_key(spec: KeySpec | None = None) -> SigningKey:
    resolved = spec or KeySpec()
    _, public = key_pair()
    jwk_value = dict(public) if resolved.public_jwk is None else dict(resolved.public_jwk)
    return SigningKey(
        key_id=resolved.key_id,
        key_revision=resolved.revision,
        public_key_jwk=jwk_value,
        state=resolved.state,
        not_before=NOW - timedelta(days=1),
        not_after=NOW + timedelta(days=1),
        retire_at=resolved.retire_at,
        revocation_id=resolved.revocation_id,
        revocation_reason="revoked" if resolved.revocation_id else None,
        supersedes_revision=resolved.supersedes_revision,
    )


def make_mapping(spec: MappingSpec | None = None) -> CapabilityMapping:
    resolved = spec or MappingSpec()
    descriptor = resolved.descriptor or {"name": resolved.original_locator}
    return CapabilityMapping(
        mapping_id=mapping_id(
            workspace_id=resolved.workspace_id,
            source_type=resolved.source_type,
            binding_id=resolved.binding_id,
            capability_kind=resolved.capability_kind,
            original_locator=resolved.original_locator,
        ),
        binding_id=resolved.binding_id,
        binding_revision=resolved.binding_revision,
        source_type=resolved.source_type,
        capability_kind=resolved.capability_kind,
        public_name=resolved.public_name,
        original_locator=resolved.original_locator,
        descriptor_digest=descriptor_digest(descriptor),
    )


def make_snapshot(
    mappings: Sequence[CapabilityMapping], spec: SnapshotSpec | None = None
) -> CapabilitySnapshot:
    resolved = spec or SnapshotSpec()
    aliases = tuple(alias_entries(mappings))
    return CapabilitySnapshot(
        workspace_id=resolved.workspace_id,
        snapshot_revision=resolved.revision,
        schema_version=SCHEMA_VERSION,
        snapshot_digest=snapshot_digest(
            workspace_id=resolved.workspace_id,
            schema_version=SCHEMA_VERSION,
            mappings=mappings,
        ),
        alias_map_digest=alias_map_digest(workspace_id=resolved.workspace_id, entries=aliases),
        source_set_digest=DIGEST_C,
        signing_key_id=resolved.signing_key_id,
        signing_key_revision=resolved.signing_key_revision,
        view_signature=resolved.signature,
        created_at=NOW,
        mappings=tuple(mappings),
    )


def make_entry(
    mapping: CapabilityMapping, *, available: bool = True, reason: str | None = None
) -> RouteAvailabilityEntry:
    return RouteAvailabilityEntry(
        mapping_id=mapping.mapping_id,
        available=available,
        reason=AvailabilityReason(reason) if reason else None,
        binding_control_revision=1,
        trust_view_revision=1,
        health_revision=1,
        observed_at=NOW,
    )


def alias_entries(mappings: Sequence[CapabilityMapping]) -> list[AliasMapEntry]:
    return [
        AliasMapEntry(
            mapping_id=mapping.mapping_id,
            binding_id=mapping.binding_id,
            capability_kind=mapping.capability_kind,
            original_locator=mapping.original_locator,
            public_name=mapping.public_name,
        )
        for mapping in mappings
    ]


def payload_of(value: Any) -> dict[str, Any]:
    return cast(dict[str, Any], value)
