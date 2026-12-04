"""基础设施集成测试的候选、控制事实与作用域构造器。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta

from mcp.capability.capability_support import (
    SCHEMA_VERSION,
    MappingSpec,
    alias_entries,
    make_mapping,
    make_snapshot,
)

from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.application.ports import SnapshotCandidate
from ars.domains.mcp.domain.catalog import (
    AliasMapEntry,
    CapabilityMapping,
    MappingMigration,
    SourceBinding,
    SourceType,
)
from ars.domains.mcp.domain.identity import alias_map_digest, source_set_digest
from ars.domains.mcp.domain.overlay import AvailabilityReason
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.scope import CallerScope

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
SCOPE = CallerScope(tenant_id="tenant-1", caller_id="caller-a", workspace_id="ws-1")
OTHER_SCOPE = CallerScope(tenant_id="tenant-1", caller_id="caller-b", workspace_id="ws-1")


def bindings(revision: str = "1") -> tuple[SourceBinding, ...]:
    return (
        SourceBinding(
            binding_id="binding-1",
            binding_revision=revision,
            source_type=SourceType.UPSTREAM_SERVER,
        ),
    )


def mappings() -> tuple[CapabilityMapping, ...]:
    return (
        make_mapping(),
        make_mapping(MappingSpec(original_locator="tool://beta", public_name="beta")),
    )


def source_digest(
    *, binding_set: Sequence[SourceBinding] | None = None, config: ViewConfig | None = None
) -> str:
    resolved_config = config or ViewConfig(exposure_config_revision=0, alias_config_revision=0)
    return source_set_digest(
        workspace_id=SCOPE.workspace_id,
        bindings=binding_set if binding_set is not None else bindings(),
        exposure_config_revision=resolved_config.exposure_config_revision,
        alias_config_revision=resolved_config.alias_config_revision,
    )


def candidate(
    *,
    mapping_set: Sequence[CapabilityMapping] | None = None,
    aliases: Sequence[AliasMapEntry] | None = None,
    migrations: Sequence[MappingMigration] = (),
    binding_set: Sequence[SourceBinding] | None = None,
    config: ViewConfig | None = None,
) -> SnapshotCandidate:
    resolved = tuple(mapping_set if mapping_set is not None else mappings())
    resolved_aliases = tuple(aliases if aliases is not None else alias_entries(resolved))
    snapshot = make_snapshot(resolved)
    return SnapshotCandidate(
        workspace_id=SCOPE.workspace_id,
        schema_version=SCHEMA_VERSION,
        mappings=resolved,
        alias_entries=resolved_aliases,
        migrations=tuple(migrations),
        snapshot_digest=snapshot.snapshot_digest,
        alias_map_digest=alias_map_digest(
            workspace_id=SCOPE.workspace_id, entries=resolved_aliases
        ),
        source_set_digest=source_digest(binding_set=binding_set, config=config),
        signing_key_id="key-1",
        signing_key_revision=1,
        view_signature="view-signature",
        created_at=NOW,
    )


def control_facts(
    mapping_set: Sequence[CapabilityMapping],
    *,
    revision: int = 1,
    available: bool = True,
) -> dict[str, MappingControlFacts]:
    return {
        str(mapping.mapping_id): MappingControlFacts(
            available=available,
            reason=AvailabilityReason.UNBOUND if available else AvailabilityReason.DISABLED,
            binding_control_revision=revision,
            trust_view_revision=revision,
            health_revision=revision,
            observed_at=NOW + timedelta(minutes=revision),
        )
        for mapping in mapping_set
    }


def facts_factory(
    mapping_set: Sequence[CapabilityMapping] | None = None,
    *,
    revision: int = 1,
    available: bool = True,
):
    resolved = tuple(mapping_set if mapping_set is not None else mappings())
    facts = control_facts(resolved, revision=revision, available=available)

    async def factory(snapshot_revision: int) -> Mapping[str, MappingControlFacts]:
        del snapshot_revision
        return facts

    return factory


async def accept_candidate(candidate):
    """仓储测试聚焦锁/CAS；签名验证由应用层专项测试覆盖。"""

    return None
