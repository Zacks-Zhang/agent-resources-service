"""发现结果 → 不可变签名候选：目录校验、mapping 身份、摘要与迁移记录。"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable
from uuid import UUID

from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.application.errors import CandidateInvalid
from ars.domains.mcp.application.ports import (
    PrivateKeyProvider,
    SigningKeyRepository,
    SnapshotCandidate,
    StoredSnapshot,
)
from ars.domains.mcp.domain.catalog import (
    AliasMapEntry,
    CapabilityKind,
    CapabilityMapping,
    CapabilitySnapshot,
    DiscoveredCapability,
    MappingMigration,
    SourceBinding,
    validate_catalog,
)
from ars.domains.mcp.domain.errors import SigningKeyUnusable
from ars.domains.mcp.domain.identity import (
    alias_map_digest,
    descriptor_digest,
    mapping_id,
    snapshot_digest,
    source_set_digest,
)
from ars.domains.mcp.domain.keys import SigningKey, can_sign
from ars.domains.mcp.domain.ports import Clock, SnapshotSigner
from ars.domains.mcp.domain.signing import envelope_payload

SCHEMA_VERSION = "1.0.0"


@runtime_checkable
class AliasPolicy(Protocol):
    """把源 locator 映射为 public alias；未显式配置时沿用原始 locator。"""

    def public_name(
        self, *, binding_id: str, capability_kind: CapabilityKind, original_locator: str
    ) -> str: ...


class OriginalLocatorAliasPolicy:
    """默认策略：public alias 等于原始 locator，冲突由目录校验拒绝。"""

    def public_name(
        self, *, binding_id: str, capability_kind: CapabilityKind, original_locator: str
    ) -> str:
        return original_locator


@dataclass(frozen=True, slots=True)
class SigningContext:
    """签名所需的依赖：当前 ACTIVE key、私钥提供者、签名器与可信时钟。"""

    keys: SigningKeyRepository
    private_keys: PrivateKeyProvider
    signer: SnapshotSigner
    clock: Clock


@dataclass(frozen=True, slots=True)
class CandidateRequest:
    """一次刷新在锁外收集的全部输入。"""

    workspace_id: str
    bindings: Sequence[SourceBinding]
    discovered: Sequence[DiscoveredCapability]
    config: ViewConfig
    migration_approval_evidence: str
    previous: StoredSnapshot | None


class SnapshotCandidateBuilder:
    """构建候选：任何目录冲突、绑定不符或不可用签名 key 都拒绝整个候选。"""

    def __init__(self, *, signing: SigningContext, aliases: AliasPolicy) -> None:
        self._signing = signing
        self._aliases = aliases

    async def build(self, request: CandidateRequest) -> SnapshotCandidate:
        now = self._signing.clock.now()
        mappings = self._mappings(request)
        validate_catalog(mappings)
        previous = request.previous
        next_revision = 1 if previous is None else previous.snapshot.snapshot_revision + 1
        snapshot_digest_value = snapshot_digest(
            workspace_id=request.workspace_id,
            schema_version=SCHEMA_VERSION,
            mappings=mappings,
        )
        alias_entries = tuple(
            AliasMapEntry(
                mapping_id=mapping.mapping_id,
                binding_id=mapping.binding_id,
                capability_kind=mapping.capability_kind,
                original_locator=mapping.original_locator,
                public_name=mapping.public_name,
            )
            for mapping in mappings
        )
        key = await self._active_key()
        private_jwk = await self._signing.private_keys.private_jwk(key.key_id, key.key_revision)
        if private_jwk is None:
            raise SigningKeyUnusable("private key for the active signing key is unavailable")
        provisional = CapabilitySnapshot(
            workspace_id=request.workspace_id,
            snapshot_revision=next_revision,
            schema_version=SCHEMA_VERSION,
            snapshot_digest=snapshot_digest_value,
            alias_map_digest=alias_map_digest(
                workspace_id=request.workspace_id, entries=alias_entries
            ),
            source_set_digest=source_set_digest(
                workspace_id=request.workspace_id,
                bindings=request.bindings,
                exposure_config_revision=request.config.exposure_config_revision,
                alias_config_revision=request.config.alias_config_revision,
            ),
            signing_key_id=key.key_id,
            signing_key_revision=key.key_revision,
            view_signature="pending",
            created_at=now,
            mappings=mappings,
        )
        signature = self._signing.signer.sign(
            envelope_payload(provisional),
            key_id=key.key_id,
            key_revision=key.key_revision,
            private_jwk=private_jwk,
        )
        return SnapshotCandidate(
            workspace_id=request.workspace_id,
            schema_version=SCHEMA_VERSION,
            mappings=mappings,
            alias_entries=alias_entries,
            migrations=self._migrations(request, mappings, next_revision),
            snapshot_digest=provisional.snapshot_digest,
            alias_map_digest=provisional.alias_map_digest,
            source_set_digest=provisional.source_set_digest,
            signing_key_id=key.key_id,
            signing_key_revision=key.key_revision,
            view_signature=signature,
            created_at=now,
        )

    def _mappings(self, request: CandidateRequest) -> tuple[CapabilityMapping, ...]:
        bindings = {binding.binding_id: binding for binding in request.bindings}
        mappings = []
        for capability in request.discovered:
            binding = bindings.get(capability.binding_id)
            if binding is None:
                raise CandidateInvalid("discovered capability references an unknown binding")
            if (
                binding.binding_revision != capability.binding_revision
                or binding.source_type != capability.source_type
            ):
                raise CandidateInvalid("discovered capability does not match its binding config")
            mappings.append(
                CapabilityMapping(
                    mapping_id=self._mapping_id(request.workspace_id, capability),
                    binding_id=capability.binding_id,
                    binding_revision=capability.binding_revision,
                    source_type=capability.source_type,
                    capability_kind=capability.capability_kind,
                    public_name=self._aliases.public_name(
                        binding_id=capability.binding_id,
                        capability_kind=capability.capability_kind,
                        original_locator=capability.original_locator,
                    ),
                    original_locator=capability.original_locator,
                    descriptor_digest=descriptor_digest(capability.descriptor),
                )
            )
        return tuple(mappings)

    def _mapping_id(self, workspace_id: str, capability: DiscoveredCapability) -> UUID:
        return mapping_id(
            workspace_id=workspace_id,
            source_type=capability.source_type,
            binding_id=capability.binding_id,
            capability_kind=capability.capability_kind,
            original_locator=capability.original_locator,
        )

    def _migrations(
        self,
        request: CandidateRequest,
        mappings: Sequence[CapabilityMapping],
        next_revision: int,
    ) -> tuple[MappingMigration, ...]:
        previous = request.previous
        if previous is None:
            return ()
        previous_by_key = {
            (item.binding_id, item.capability_kind, item.public_name): item
            for item in previous.mappings
        }
        previous_by_binding: dict[tuple[str, CapabilityKind], list[CapabilityMapping]] = {}
        for item in previous.mappings:
            previous_by_binding.setdefault((item.binding_id, item.capability_kind), []).append(item)
        migrations = []
        used_from: set[UUID] = set()
        for mapping in mappings:
            old = previous_by_key.get(
                (mapping.binding_id, mapping.capability_kind, mapping.public_name)
            )
            if old is None:
                candidates = previous_by_binding.get(
                    (mapping.binding_id, mapping.capability_kind), []
                )
                if len(candidates) == 1:
                    old = candidates[0]
            if old is not None and old.mapping_id != mapping.mapping_id:
                if old.mapping_id in used_from:
                    continue
                used_from.add(old.mapping_id)
                migrations.append(
                    MappingMigration(
                        from_mapping_id=old.mapping_id,
                        to_mapping_id=mapping.mapping_id,
                        reason="upstream_locator_changed",
                        approval_evidence=request.migration_approval_evidence,
                        effective_snapshot_revision=next_revision,
                    )
                )
        return tuple(migrations)

    async def _active_key(self) -> SigningKey:
        key = await self._signing.keys.active_key()
        if key is None:
            raise SigningKeyUnusable("no ACTIVE capability view signing key")
        now = self._signing.clock.now()
        if not can_sign(
            state=key.state,
            now=now,
            not_before=key.not_before,
            not_after=key.not_after,
            retire_at=key.retire_at,
        ):
            raise SigningKeyUnusable("active signing key is outside its signing window")
        return key
