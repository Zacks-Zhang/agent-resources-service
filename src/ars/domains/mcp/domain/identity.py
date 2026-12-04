"""稳定身份与规范化摘要：mapping_id、目录摘要与控制事实摘要。"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ars.contracts.canonicalization import canonical_bytes

from ._validation import (
    ensure_identifier,
    ensure_json_object,
    ensure_mapping_ints,
    ensure_nonempty,
    ensure_positive,
)
from .catalog import (
    AliasMapEntry,
    CapabilityKind,
    CapabilityMapping,
    SourceBinding,
    SourceType,
)
from .keys import KeyState

WORKSPACE_NAMESPACE = uuid.NAMESPACE_URL


def workspace_namespace(workspace_id: str) -> uuid.UUID:
    ensure_identifier(workspace_id, "workspace_id")
    return uuid.uuid5(WORKSPACE_NAMESPACE, f"urn:ars:mcp:workspace:{workspace_id}")


def digest_payload(payload: object) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(payload)).hexdigest()


def mapping_id(
    *,
    workspace_id: str,
    source_type: SourceType,
    binding_id: str,
    capability_kind: CapabilityKind,
    original_locator: str,
) -> uuid.UUID:
    """派生稳定 mapping 身份：刻意排除 snapshot/binding revision 与 public alias。"""

    ensure_identifier(workspace_id, "workspace_id")
    ensure_identifier(binding_id, "binding_id")
    ensure_nonempty(original_locator, "original_locator")
    payload = canonical_bytes(
        {
            "source_type": source_type.value,
            "binding_id": binding_id,
            "capability_kind": capability_kind.value,
            "original_locator": original_locator,
        }
    )
    return uuid.uuid5(workspace_namespace(workspace_id), payload.decode("utf-8"))


def descriptor_digest(descriptor: Mapping[str, object]) -> str:
    return digest_payload(ensure_json_object(descriptor, "descriptor"))


def _mapping_payload(mapping: CapabilityMapping) -> dict[str, object]:
    return {
        "mapping_id": str(mapping.mapping_id),
        "binding_id": mapping.binding_id,
        "binding_revision": mapping.binding_revision,
        "source_type": mapping.source_type.value,
        "capability_kind": mapping.capability_kind.value,
        "public_name": mapping.public_name,
        "original_locator": mapping.original_locator,
        "descriptor_digest": mapping.descriptor_digest,
    }


def snapshot_digest(
    *, workspace_id: str, schema_version: str, mappings: Sequence[CapabilityMapping]
) -> str:
    ensure_identifier(workspace_id, "workspace_id")
    return digest_payload(
        {
            "schema_version": schema_version,
            "workspace_id": workspace_id,
            "mappings": [
                _mapping_payload(mapping)
                for mapping in sorted(mappings, key=lambda item: str(item.mapping_id))
            ],
        }
    )


def alias_map_digest(*, workspace_id: str, entries: Sequence[AliasMapEntry]) -> str:
    ensure_identifier(workspace_id, "workspace_id")
    return digest_payload(
        {
            "workspace_id": workspace_id,
            "entries": [
                {
                    "mapping_id": str(entry.mapping_id),
                    "binding_id": entry.binding_id,
                    "capability_kind": entry.capability_kind.value,
                    "original_locator": entry.original_locator,
                    "public_name": entry.public_name,
                }
                for entry in sorted(entries, key=lambda item: str(item.mapping_id))
            ],
        }
    )


def source_set_digest(
    *,
    workspace_id: str,
    bindings: Sequence[SourceBinding],
    exposure_config_revision: int,
    alias_config_revision: int,
) -> str:
    """覆盖绑定集合、binding revision、facade contract revision 与暴露/别名配置。"""

    ensure_identifier(workspace_id, "workspace_id")
    ensure_positive(exposure_config_revision, "exposure_config_revision", allow_zero=True)
    ensure_positive(alias_config_revision, "alias_config_revision", allow_zero=True)
    return digest_payload(
        {
            "workspace_id": workspace_id,
            "bindings": [
                {
                    "binding_id": binding.binding_id,
                    "binding_revision": binding.binding_revision,
                    "source_type": binding.source_type.value,
                    "facade_contract_revision": binding.facade_contract_revision,
                }
                for binding in sorted(bindings, key=lambda item: item.binding_id)
            ],
            "exposure_config_revision": exposure_config_revision,
            "alias_config_revision": alias_config_revision,
        }
    )


@dataclass(frozen=True, slots=True)
class OverlayBasis:
    """生成一个 overlay 时使用的控制 revision 集合。"""

    binding_control_revisions: Mapping[str, int]
    trust_view_revision: int
    health_revision: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "binding_control_revisions",
            ensure_mapping_ints(self.binding_control_revisions, "binding_control_revisions"),
        )
        ensure_positive(self.trust_view_revision, "trust_view_revision", allow_zero=True)
        ensure_positive(self.health_revision, "health_revision", allow_zero=True)


def overlay_basis_digest(basis: OverlayBasis) -> str:
    return digest_payload(
        {
            "binding_control_revisions": dict(basis.binding_control_revisions),
            "trust_view_revision": basis.trust_view_revision,
            "health_revision": basis.health_revision,
        }
    )


@dataclass(frozen=True, slots=True)
class ControlFacts:
    """查询期控制事实：必须包含 signing_key_id、key_revision 与 state。"""

    signing_key_id: str
    key_revision: int
    state: KeyState
    binding_control_revisions: Mapping[str, int]
    trust_view_revision: int
    health_revision: int

    def __post_init__(self) -> None:
        ensure_identifier(self.signing_key_id, "signing_key_id")
        ensure_positive(self.key_revision, "key_revision")
        object.__setattr__(
            self,
            "binding_control_revisions",
            ensure_mapping_ints(self.binding_control_revisions, "binding_control_revisions"),
        )
        ensure_positive(self.trust_view_revision, "trust_view_revision", allow_zero=True)
        ensure_positive(self.health_revision, "health_revision", allow_zero=True)


def control_facts_digest(facts: ControlFacts) -> str:
    return digest_payload(
        {
            "signing_key_id": facts.signing_key_id,
            "key_revision": facts.key_revision,
            "state": facts.state.value,
            "binding_control_revisions": dict(facts.binding_control_revisions),
            "trust_view_revision": facts.trust_view_revision,
            "health_revision": facts.health_revision,
        }
    )
