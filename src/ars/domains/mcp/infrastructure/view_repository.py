"""能力视图仓储：head 锁、CAS、完整 overlay 与原子发布。"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.application.ports import (
    OverlayPublication,
    PublishOutcome,
    SnapshotCandidate,
    SnapshotPublication,
    StoredSnapshot,
)
from ars.domains.mcp.domain.catalog import (
    CapabilitySnapshot,
    SourceBinding,
    SourceType,
    validate_catalog,
)
from ars.domains.mcp.domain.errors import CapabilityViewChanged
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.identity import source_set_digest
from ars.domains.mcp.domain.overlay import RouteAvailabilityOverlay
from ars.domains.mcp.domain.overlay_builder import (
    MappingControlFacts,
    OverlayRequest,
    build_overlay,
)
from ars.domains.mcp.domain.scope import CallerScope

from ._session import caller_transaction, int_value
from ._sql import (
    ALIAS_ENTRIES,
    BINDINGS,
    HEAD,
    HEAD_FOR_UPDATE,
    LOCK,
    MAPPINGS,
    MIGRATIONS,
    OVERLAY,
    OVERLAY_ENTRIES,
    SNAPSHOT,
    VIEW_CONFIG,
)
from ._view_rows import (
    HeadAdvance,
    advance_head,
    alias_from_row,
    basis_from_facts,
    check_expected,
    check_snapshot_expected,
    ensure_migration_base,
    entry_from_row,
    has_lower_revision,
    head_from_row,
    insert_overlay,
    insert_snapshot,
    mapping_from_row,
    migration_from_row,
    overlay_from_row,
    scope_parameters,
    snapshot_from_row,
    validate_alias_coverage,
    validate_overlay,
)
from .publication_events import insert_publication_event


class PostgresCapabilityViewRepository:
    """每个发布事务锁定 workspace head，提交即组合视图的线性化点。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def load_head(self, scope: CallerScope) -> ViewHead | None:
        async with caller_transaction(self._factory, scope) as session:
            row = (
                (await session.execute(text(HEAD), scope_parameters(scope)))
                .mappings()
                .one_or_none()
            )
            return None if row is None else head_from_row(row, scope)

    async def load_snapshot(
        self, scope: CallerScope, snapshot_revision: int
    ) -> StoredSnapshot | None:
        async with caller_transaction(self._factory, scope) as session:
            parameters = scope_parameters(scope, snapshot_revision=snapshot_revision)
            row = (await session.execute(text(SNAPSHOT), parameters)).mappings().one_or_none()
            if row is None:
                return None
            mappings = [
                mapping_from_row(item)
                for item in (await session.execute(text(MAPPINGS), parameters)).mappings()
            ]
            aliases = [
                alias_from_row(item)
                for item in (await session.execute(text(ALIAS_ENTRIES), parameters)).mappings()
            ]
            migrations = [
                migration_from_row(item)
                for item in (await session.execute(text(MIGRATIONS), parameters)).mappings()
            ]
            snapshot = snapshot_from_row(row, scope, mappings)
            return StoredSnapshot(
                snapshot=snapshot,
                mappings=tuple(mappings),
                alias_entries=tuple(aliases),
                migrations=tuple(migrations),
            )

    async def load_overlay(
        self, scope: CallerScope, snapshot_revision: int, overlay_revision: int
    ) -> RouteAvailabilityOverlay | None:
        async with caller_transaction(self._factory, scope) as session:
            return await self._overlay(session, scope, snapshot_revision, overlay_revision)

    async def publish_snapshot(
        self, scope: CallerScope, *, publication: SnapshotPublication
    ) -> PublishOutcome:
        async with caller_transaction(self._factory, scope) as session:
            await self._lock(session, scope)
            head = await self._locked_head(session, scope)
            check_snapshot_expected(head, publication.expected)
            await publication.candidate_validator(publication.candidate)
            validate_catalog(publication.candidate.mappings)
            await self._ensure_source_set(session, scope, publication)
            snapshot_revision = (head.snapshot_revision if head else 0) + 1
            ensure_migration_base(publication.candidate, snapshot_revision)
            validate_alias_coverage(publication.candidate)
            facts = await publication.facts_factory(snapshot_revision)
            snapshot = snapshot_from_candidate(
                publication.candidate, scope.workspace_id, snapshot_revision
            )
            overlay = build_overlay(
                OverlayRequest(
                    workspace_id=scope.workspace_id,
                    snapshot_revision=snapshot_revision,
                    mappings=snapshot.mappings,
                    facts=facts,
                    basis=basis_from_facts(facts),
                    now=publication.candidate.created_at,
                    overlay_revision=(head.overlay_revision if head else 0) + 1,
                )
            )
            validate_overlay(snapshot, overlay)
            await insert_snapshot(session, scope, snapshot, publication.candidate)
            await insert_overlay(session, scope, overlay)
            new_head = await advance_head(
                session,
                scope,
                HeadAdvance(
                    head=head,
                    snapshot=snapshot,
                    overlay=overlay,
                    actor=publication.actor,
                    updated_at=publication.candidate.created_at,
                ),
            )
            await insert_publication_event(session, scope, new_head, publication.actor)
            return PublishOutcome(head=new_head, status="published")

    async def publish_overlay(
        self, scope: CallerScope, *, publication: OverlayPublication
    ) -> PublishOutcome:
        async with caller_transaction(self._factory, scope) as session:
            await self._lock(session, scope)
            head = await self._locked_head(session, scope)
            if head is None:
                raise CapabilityViewChanged("no published head for this workspace")
            check_expected(head, publication.expected)
            if publication.snapshot_revision != head.snapshot_revision:
                raise CapabilityViewChanged("overlay candidate targets another snapshot")
            facts = await publication.facts_factory(head.snapshot_revision)
            snapshot = await self._snapshot_only(session, scope, head.snapshot_revision)
            overlay = build_overlay(
                OverlayRequest(
                    workspace_id=scope.workspace_id,
                    snapshot_revision=head.snapshot_revision,
                    mappings=snapshot.mappings,
                    facts=facts,
                    basis=basis_from_facts(facts),
                    now=_overlay_now(facts, head.updated_at),
                    overlay_revision=head.overlay_revision + 1,
                )
            )
            validate_overlay(snapshot, overlay)
            if overlay.overlay_digest == head.overlay_digest:
                return PublishOutcome(head=head, status="unchanged")
            current = await self._overlay(
                session, scope, head.snapshot_revision, head.overlay_revision
            )
            if has_lower_revision(overlay, current):
                return PublishOutcome(head=head, status="discarded")
            await insert_overlay(session, scope, overlay)
            new_head = await advance_head(
                session,
                scope,
                HeadAdvance(
                    head=head,
                    snapshot=snapshot,
                    overlay=overlay,
                    actor=publication.actor,
                    updated_at=overlay.created_at,
                ),
            )
            return PublishOutcome(head=new_head, status="published")

    async def _lock(self, session: AsyncSession, scope: CallerScope) -> None:
        key = f"mcp-capability-view:{scope.tenant_id}:{scope.caller_id}:{scope.workspace_id}"
        await session.execute(text(LOCK), {"scope_key": key})

    async def _locked_head(self, session: AsyncSession, scope: CallerScope) -> ViewHead | None:
        row = (
            (await session.execute(text(HEAD_FOR_UPDATE), scope_parameters(scope)))
            .mappings()
            .one_or_none()
        )
        return None if row is None else head_from_row(row, scope)

    async def _ensure_source_set(
        self, session: AsyncSession, scope: CallerScope, publication: SnapshotPublication
    ) -> None:
        config = await self._view_config(session, scope)
        bindings = [
            SourceBinding(
                binding_id=row["binding_id"],
                binding_revision=row["binding_revision"],
                source_type=SourceType(row["source_type"]),
                facade_contract_revision=row["facade_contract_revision"],
            )
            for row in (await session.execute(text(BINDINGS), scope_parameters(scope))).mappings()
        ]
        digest = source_set_digest(
            workspace_id=scope.workspace_id,
            bindings=bindings,
            exposure_config_revision=config.exposure_config_revision,
            alias_config_revision=config.alias_config_revision,
        )
        if digest != publication.candidate.source_set_digest:
            raise CapabilityViewChanged("binding or alias configuration changed during refresh")

    async def _view_config(self, session: AsyncSession, scope: CallerScope) -> ViewConfig:
        row = (
            (await session.execute(text(VIEW_CONFIG), scope_parameters(scope)))
            .mappings()
            .one_or_none()
        )
        if row is None:
            return ViewConfig(exposure_config_revision=0, alias_config_revision=0)
        return ViewConfig(
            exposure_config_revision=int_value(row, "exposure_config_revision"),
            alias_config_revision=int_value(row, "alias_config_revision"),
        )

    async def _snapshot_only(
        self, session: AsyncSession, scope: CallerScope, snapshot_revision: int
    ) -> CapabilitySnapshot:
        parameters = scope_parameters(scope, snapshot_revision=snapshot_revision)
        row = (await session.execute(text(SNAPSHOT), parameters)).mappings().one()
        mappings = [
            mapping_from_row(item)
            for item in (await session.execute(text(MAPPINGS), parameters)).mappings()
        ]
        return snapshot_from_row(row, scope, mappings)

    async def _overlay(
        self,
        session: AsyncSession,
        scope: CallerScope,
        snapshot_revision: int,
        overlay_revision: int,
    ) -> RouteAvailabilityOverlay | None:
        parameters = scope_parameters(
            scope, snapshot_revision=snapshot_revision, overlay_revision=overlay_revision
        )
        row = (await session.execute(text(OVERLAY), parameters)).mappings().one_or_none()
        if row is None:
            return None
        entries = [
            entry_from_row(item)
            for item in (await session.execute(text(OVERLAY_ENTRIES), parameters)).mappings()
        ]
        return overlay_from_row(row, scope, entries)


def snapshot_from_candidate(
    candidate: SnapshotCandidate, workspace_id: str, snapshot_revision: int
) -> CapabilitySnapshot:
    return CapabilitySnapshot(
        workspace_id=workspace_id,
        snapshot_revision=snapshot_revision,
        schema_version=candidate.schema_version,
        snapshot_digest=candidate.snapshot_digest,
        alias_map_digest=candidate.alias_map_digest,
        source_set_digest=candidate.source_set_digest,
        signing_key_id=candidate.signing_key_id,
        signing_key_revision=candidate.signing_key_revision,
        view_signature=candidate.view_signature,
        created_at=candidate.created_at,
        mappings=candidate.mappings,
    )


def _overlay_now(facts: Mapping[str, MappingControlFacts], fallback: datetime) -> datetime:
    observed = [value.observed_at for value in facts.values()]
    return max(observed, default=fallback)
