"""不可变能力目录：绑定、发现结果、映射、AliasMap、快照与显式迁移。"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from ._validation import (
    ensure_aware,
    ensure_digest,
    ensure_identifier,
    ensure_json_object,
    ensure_nonempty,
    ensure_positive,
)
from .errors import AliasConflict, SourceLocatorDuplicate

SCHEMA_VERSION = re.compile(r"[1-9][0-9]*\.[0-9]+\.[0-9]+")


def _ensure_kind(value: object, name: str) -> None:
    if not isinstance(value, CapabilityKind):
        raise ValueError(f"{name} must be a CapabilityKind")


def _ensure_source(value: object, name: str) -> None:
    if not isinstance(value, SourceType):
        raise ValueError(f"{name} must be a SourceType")


class CapabilityKind(StrEnum):
    TOOL = "tool"
    RESOURCE = "resource"
    RESOURCE_TEMPLATE = "resource_template"
    PROMPT = "prompt"
    EXTENSION = "extension"


class SourceType(StrEnum):
    UPSTREAM_SERVER = "upstream_server"
    DOMAIN_FACADE = "domain_facade"


@dataclass(frozen=True, slots=True)
class SourceBinding:
    """参与一次快照生成的逻辑来源及其固定 revision。"""

    binding_id: str
    binding_revision: str
    source_type: SourceType
    facade_contract_revision: str | None = None

    def __post_init__(self) -> None:
        ensure_identifier(self.binding_id, "binding_id")
        ensure_nonempty(self.binding_revision, "binding_revision")
        _ensure_source(self.source_type, "source_type")
        if self.source_type is SourceType.DOMAIN_FACADE:
            if self.facade_contract_revision is None:
                raise ValueError("domain facade binding requires facade_contract_revision")
        elif self.facade_contract_revision is not None:
            raise ValueError("upstream server binding must not declare facade_contract_revision")


@dataclass(frozen=True, slots=True)
class DiscoveredCapability:
    """发现端口返回的单条能力，尚未派生 mapping_id。"""

    binding_id: str
    binding_revision: str
    source_type: SourceType
    capability_kind: CapabilityKind
    original_locator: str
    descriptor: Mapping[str, object]

    def __post_init__(self) -> None:
        ensure_identifier(self.binding_id, "binding_id")
        ensure_nonempty(self.binding_revision, "binding_revision")
        ensure_nonempty(self.original_locator, "original_locator")
        _ensure_source(self.source_type, "source_type")
        _ensure_kind(self.capability_kind, "capability_kind")
        object.__setattr__(self, "descriptor", ensure_json_object(self.descriptor, "descriptor"))


@dataclass(frozen=True, slots=True)
class CapabilityMapping:
    """某个 snapshot revision 内的不可变映射行。"""

    mapping_id: UUID
    binding_id: str
    binding_revision: str
    source_type: SourceType
    capability_kind: CapabilityKind
    public_name: str
    original_locator: str
    descriptor_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.mapping_id, UUID):
            raise ValueError("mapping_id must be a UUID")
        ensure_identifier(self.binding_id, "binding_id")
        ensure_nonempty(self.binding_revision, "binding_revision")
        ensure_nonempty(self.public_name, "public_name")
        ensure_nonempty(self.original_locator, "original_locator")
        _ensure_source(self.source_type, "source_type")
        _ensure_kind(self.capability_kind, "capability_kind")
        ensure_digest(self.descriptor_digest, "descriptor_digest")


@dataclass(frozen=True, slots=True)
class AliasMapEntry:
    """随 snapshot 原子发布的不可变双向 alias 行。"""

    mapping_id: UUID
    binding_id: str
    capability_kind: CapabilityKind
    original_locator: str
    public_name: str

    def __post_init__(self) -> None:
        if not isinstance(self.mapping_id, UUID):
            raise ValueError("mapping_id must be a UUID")
        ensure_identifier(self.binding_id, "binding_id")
        ensure_nonempty(self.original_locator, "original_locator")
        ensure_nonempty(self.public_name, "public_name")
        _ensure_kind(self.capability_kind, "capability_kind")


@dataclass(frozen=True, slots=True)
class MappingMigration:
    """locator 改变或绑定替换时显式记录的 from -> to 迁移。"""

    from_mapping_id: UUID
    to_mapping_id: UUID
    reason: str
    approval_evidence: str | None
    effective_snapshot_revision: int

    def __post_init__(self) -> None:
        if not isinstance(self.from_mapping_id, UUID) or not isinstance(self.to_mapping_id, UUID):
            raise ValueError("migration endpoints must be UUIDs")
        if self.from_mapping_id == self.to_mapping_id:
            raise ValueError("migration endpoints must differ")
        ensure_nonempty(self.reason, "reason")
        if self.approval_evidence is not None:
            ensure_nonempty(self.approval_evidence, "approval_evidence")
        ensure_positive(self.effective_snapshot_revision, "effective_snapshot_revision")


@dataclass(frozen=True, slots=True)
class CapabilitySnapshot:
    """workspace 内单调递增的不可变能力目录 revision。"""

    workspace_id: str
    snapshot_revision: int
    schema_version: str
    snapshot_digest: str
    alias_map_digest: str
    source_set_digest: str
    signing_key_id: str
    signing_key_revision: int
    view_signature: str
    created_at: datetime
    mappings: tuple[CapabilityMapping, ...]

    def __post_init__(self) -> None:
        ensure_identifier(self.workspace_id, "workspace_id")
        ensure_positive(self.snapshot_revision, "snapshot_revision")
        if SCHEMA_VERSION.fullmatch(self.schema_version) is None:
            raise ValueError("schema_version must be semantic version text")
        ensure_digest(self.snapshot_digest, "snapshot_digest")
        ensure_digest(self.alias_map_digest, "alias_map_digest")
        ensure_digest(self.source_set_digest, "source_set_digest")
        ensure_identifier(self.signing_key_id, "signing_key_id")
        ensure_positive(self.signing_key_revision, "signing_key_revision")
        ensure_nonempty(self.view_signature, "view_signature")
        ensure_aware(self.created_at, "created_at")
        identifiers = [mapping.mapping_id for mapping in self.mappings]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("snapshot mappings must have unique mapping_id values")


def validate_catalog(mappings: Sequence[CapabilityMapping]) -> None:
    """发布前检查源侧与暴露侧唯一键；任何冲突都拒绝整个候选目录。"""

    source_keys: set[tuple[str, CapabilityKind, str]] = set()
    public_keys: set[tuple[CapabilityKind, str]] = set()
    for mapping in mappings:
        source_key = (mapping.binding_id, mapping.capability_kind, mapping.original_locator)
        if source_key in source_keys:
            raise SourceLocatorDuplicate(f"duplicate source locator: {mapping.original_locator}")
        source_keys.add(source_key)
        public_key = (mapping.capability_kind, mapping.public_name)
        if public_key in public_keys:
            raise AliasConflict(f"duplicate public alias: {mapping.public_name}")
        public_keys.add(public_key)
