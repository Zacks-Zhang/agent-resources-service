"""发布编排：锁外构建候选，锁内由仓储以最新控制事实重算完整 overlay。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ars.domains.mcp.application.candidate import CandidateRequest, SnapshotCandidateBuilder
from ars.domains.mcp.application.config import ViewConfigPort
from ars.domains.mcp.application.errors import CapabilityViewUnavailable
from ars.domains.mcp.application.ports import (
    BindingConfigRepository,
    CapabilityViewRepository,
    ControlFactsPort,
    ExpectedBase,
    OverlayPublication,
    PublishOutcome,
    SnapshotPublication,
    StoredSnapshot,
)
from ars.domains.mcp.domain.catalog import CapabilityMapping, DiscoveredCapability
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.scope import CallerScope


@dataclass(frozen=True, slots=True)
class PublisherSources:
    """发布所需的 workspace 配置来源。"""

    bindings: BindingConfigRepository
    config: ViewConfigPort


@dataclass(frozen=True, slots=True)
class RefreshRequest:
    """一次刷新请求：期望基线、发现结果、操作者与迁移审批证据。"""

    expected: ExpectedBase
    discovered: Sequence[DiscoveredCapability]
    actor: str
    migration_approval_evidence: str | None


class CapabilityViewPublisher:
    """刷新 snapshot 与单独前进 overlay 的应用入口。"""

    def __init__(
        self,
        *,
        views: CapabilityViewRepository,
        sources: PublisherSources,
        facts: ControlFactsPort,
        builder: SnapshotCandidateBuilder,
    ) -> None:
        self._views = views
        self._sources = sources
        self._facts = facts
        self._builder = builder

    async def refresh(self, scope: CallerScope, *, request: RefreshRequest) -> PublishOutcome:
        config = await self._sources.config.current_config(scope)
        bindings = await self._sources.bindings.current_bindings(scope)
        previous = await self._previous(scope)
        candidate = await self._builder.build(
            CandidateRequest(
                workspace_id=scope.workspace_id,
                bindings=bindings,
                discovered=request.discovered,
                config=config,
                migration_approval_evidence=request.migration_approval_evidence,
                previous=previous,
            )
        )
        publication = SnapshotPublication(
            candidate=candidate,
            expected=request.expected,
            actor=request.actor,
            facts_factory=self._facts_factory(scope, candidate.mappings),
            candidate_validator=self._builder.validate_candidate,
        )
        return await self._views.publish_snapshot(scope, publication=publication)

    async def publish_overlay(
        self, scope: CallerScope, *, expected: ExpectedBase, actor: str
    ) -> PublishOutcome:
        stored = await self._views.load_snapshot(scope, expected.snapshot_revision)
        if stored is None:
            raise CapabilityViewUnavailable("expected snapshot is not visible in this scope")
        publication = OverlayPublication(
            snapshot_revision=expected.snapshot_revision,
            expected=expected,
            actor=actor,
            facts_factory=self._facts_factory(scope, stored.mappings),
        )
        return await self._views.publish_overlay(scope, publication=publication)

    async def _previous(self, scope: CallerScope) -> StoredSnapshot | None:
        head = await self._views.load_head(scope)
        if head is None:
            return None
        stored = await self._views.load_snapshot(scope, head.snapshot_revision)
        if stored is None:
            raise CapabilityViewUnavailable("current head references an invisible snapshot")
        return stored

    def _facts_factory(self, scope: CallerScope, mappings: Sequence[CapabilityMapping]):
        mapping_ids = tuple(str(mapping.mapping_id) for mapping in mappings)

        async def factory(snapshot_revision: int) -> Mapping[str, MappingControlFacts]:
            return await self._facts.current_facts(scope, snapshot_revision, mapping_ids)

        return factory
