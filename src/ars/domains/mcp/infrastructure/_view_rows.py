"""能力视图行转换、完整性校验与不可变写入。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from ars.domains.mcp.application.ports import (
    ExpectedBase,
    SnapshotCandidate,
)
from ars.domains.mcp.domain.catalog import (
    AliasMapEntry,
    CapabilityKind,
    CapabilityMapping,
    CapabilitySnapshot,
    MappingMigration,
    SourceType,
)
from ars.domains.mcp.domain.errors import (
    ExpectedBaseMismatch,
    OverlayIncomplete,
)
from ars.domains.mcp.domain.head import ViewHead
from ars.domains.mcp.domain.identity import OverlayBasis
from ars.domains.mcp.domain.overlay import (
    AvailabilityReason,
    RouteAvailabilityEntry,
    RouteAvailabilityOverlay,
    validate_overlay_completeness,
)
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.scope import CallerScope

from ._session import (
    bool_value,
    datetime_value,
    int_value,
    optional_datetime,
    optional_text,
    text_value,
    uuid_value,
)
from ._sql import (
    INSERT_ALIAS,
    INSERT_ENTRY,
    INSERT_HEAD,
    INSERT_MAPPING,
    INSERT_MIGRATION,
    INSERT_OVERLAY,
    INSERT_SNAPSHOT,
    UPDATE_HEAD,
)


def scope_parameters(scope: CallerScope, **extra: object) -> dict[str, object]:
    return {
        "tenant_id": scope.tenant_id,
        "caller_id": scope.caller_id,
        "workspace_id": scope.workspace_id,
        **extra,
    }


def check_expected(head: ViewHead, expected: ExpectedBase) -> None:
    """overlay 发布严格比较 head 三元组。"""

    observed = (head.head_epoch, head.snapshot_revision, head.overlay_revision)
    if observed != (expected.head_epoch, expected.snapshot_revision, expected.overlay_revision):
        raise ExpectedBaseMismatch("head advanced since the candidate was built")


def check_snapshot_expected(head: ViewHead | None, expected: ExpectedBase) -> None:
    """刷新只固定 snapshot 身份；仅 overlay 前进不阻止刷新。"""

    observed = head.snapshot_revision if head is not None else 0
    if observed != expected.snapshot_revision:
        raise ExpectedBaseMismatch("snapshot advanced since the candidate was built")


def head_from_row(row: Mapping[str, Any], scope: CallerScope) -> ViewHead:
    return ViewHead(
        workspace_id=scope.workspace_id,
        head_epoch=int_value(row, "head_epoch"),
        snapshot_revision=int_value(row, "snapshot_revision"),
        snapshot_digest=text_value(row, "snapshot_digest"),
        overlay_revision=int_value(row, "overlay_revision"),
        overlay_digest=text_value(row, "overlay_digest"),
        basis_digest=text_value(row, "basis_digest"),
        updated_at=datetime_value(row, "updated_at"),
        updated_by=text_value(row, "updated_by"),
    )


def snapshot_from_row(
    row: Mapping[str, Any], scope: CallerScope, mappings: Sequence[CapabilityMapping]
) -> CapabilitySnapshot:
    return CapabilitySnapshot(
        workspace_id=scope.workspace_id,
        snapshot_revision=int_value(row, "snapshot_revision"),
        schema_version=text_value(row, "schema_version"),
        snapshot_digest=text_value(row, "snapshot_digest"),
        alias_map_digest=text_value(row, "alias_map_digest"),
        source_set_digest=text_value(row, "source_set_digest"),
        signing_key_id=text_value(row, "signing_key_id"),
        signing_key_revision=int_value(row, "signing_key_revision"),
        view_signature=text_value(row, "view_signature"),
        created_at=datetime_value(row, "created_at"),
        mappings=tuple(mappings),
    )


def mapping_from_row(row: Mapping[str, Any]) -> CapabilityMapping:
    return CapabilityMapping(
        mapping_id=uuid_value(row, "mapping_id"),
        binding_id=text_value(row, "binding_id"),
        binding_revision=text_value(row, "binding_revision"),
        source_type=SourceType(text_value(row, "source_type")),
        capability_kind=CapabilityKind(text_value(row, "capability_kind")),
        public_name=text_value(row, "public_name"),
        original_locator=text_value(row, "original_locator"),
        descriptor_digest=text_value(row, "descriptor_digest"),
    )


def alias_from_row(row: Mapping[str, Any]) -> AliasMapEntry:
    return AliasMapEntry(
        mapping_id=uuid_value(row, "mapping_id"),
        binding_id=text_value(row, "binding_id"),
        capability_kind=CapabilityKind(text_value(row, "capability_kind")),
        original_locator=text_value(row, "original_locator"),
        public_name=text_value(row, "public_name"),
    )


def migration_from_row(row: Mapping[str, Any]) -> MappingMigration:
    return MappingMigration(
        from_mapping_id=uuid_value(row, "from_mapping_id"),
        to_mapping_id=uuid_value(row, "to_mapping_id"),
        reason=text_value(row, "reason"),
        approval_evidence=optional_text(row, "approval_evidence"),
        effective_snapshot_revision=int_value(row, "effective_snapshot_revision"),
    )


def entry_from_row(row: Mapping[str, Any]) -> RouteAvailabilityEntry:
    reason = optional_text(row, "reason")
    return RouteAvailabilityEntry(
        mapping_id=uuid_value(row, "mapping_id"),
        available=bool_value(row, "available"),
        reason=AvailabilityReason(reason) if reason is not None else None,
        binding_control_revision=int_value(row, "binding_control_revision"),
        trust_view_revision=int_value(row, "trust_view_revision"),
        health_revision=int_value(row, "health_revision"),
        observed_at=datetime_value(row, "observed_at"),
        retry_after=optional_datetime(row, "retry_after"),
    )


def overlay_from_row(
    row: Mapping[str, Any],
    scope: CallerScope,
    entries: Sequence[RouteAvailabilityEntry],
) -> RouteAvailabilityOverlay:
    return RouteAvailabilityOverlay(
        workspace_id=scope.workspace_id,
        snapshot_revision=int_value(row, "snapshot_revision"),
        overlay_revision=int_value(row, "overlay_revision"),
        overlay_digest=text_value(row, "overlay_digest"),
        basis_digest=text_value(row, "basis_digest"),
        mapping_count=int_value(row, "mapping_count"),
        entries=tuple(entries),
        created_at=datetime_value(row, "created_at"),
    )


def basis_from_facts(facts: Mapping[str, MappingControlFacts]) -> OverlayBasis:
    """basis 覆盖每个 mapping 的 binding 控制 revision 与最大 trust/health revision。"""

    return OverlayBasis(
        binding_control_revisions={
            key: value.binding_control_revision for key, value in facts.items()
        },
        trust_view_revision=max((value.trust_view_revision for value in facts.values()), default=0),
        health_revision=max((value.health_revision for value in facts.values()), default=0),
    )


def has_lower_revision(
    candidate: RouteAvailabilityOverlay, current: RouteAvailabilityOverlay | None
) -> bool:
    """任一 mapping 的输入 revision 低于当前 head 已应用的 basis 即丢弃候选。"""

    if current is None:
        return False
    applied = {entry.mapping_id: entry for entry in current.entries}
    for entry in candidate.entries:
        previous = applied.get(entry.mapping_id)
        if previous is None:
            continue
        if (
            entry.binding_control_revision < previous.binding_control_revision
            or entry.trust_view_revision < previous.trust_view_revision
            or entry.health_revision < previous.health_revision
        ):
            return True
    return False


def validate_alias_coverage(candidate: SnapshotCandidate) -> None:
    identifiers = {entry.mapping_id for entry in candidate.alias_entries}
    expected = {mapping.mapping_id for mapping in candidate.mappings}
    if len(candidate.alias_entries) != len(candidate.mappings) or identifiers != expected:
        raise OverlayIncomplete("alias map must cover every snapshot mapping exactly once")


async def insert_snapshot(
    session: AsyncSession,
    scope: CallerScope,
    snapshot: CapabilitySnapshot,
    candidate: SnapshotCandidate,
) -> None:
    await session.execute(
        text(INSERT_SNAPSHOT),
        scope_parameters(
            scope,
            snapshot_revision=snapshot.snapshot_revision,
            schema_version=snapshot.schema_version,
            snapshot_digest=snapshot.snapshot_digest,
            alias_map_digest=snapshot.alias_map_digest,
            source_set_digest=snapshot.source_set_digest,
            signing_key_id=snapshot.signing_key_id,
            signing_key_revision=snapshot.signing_key_revision,
            view_signature=snapshot.view_signature,
            created_at=snapshot.created_at,
        ),
    )
    if snapshot.mappings:
        await session.execute(
            text(INSERT_MAPPING),
            [
                scope_parameters(
                    scope,
                    snapshot_revision=snapshot.snapshot_revision,
                    mapping_id=str(mapping.mapping_id),
                    binding_id=mapping.binding_id,
                    binding_revision=mapping.binding_revision,
                    source_type=mapping.source_type.value,
                    capability_kind=mapping.capability_kind.value,
                    public_name=mapping.public_name,
                    original_locator=mapping.original_locator,
                    descriptor_digest=mapping.descriptor_digest,
                )
                for mapping in snapshot.mappings
            ],
        )
    if candidate.alias_entries:
        await session.execute(
            text(INSERT_ALIAS),
            [
                scope_parameters(
                    scope,
                    snapshot_revision=snapshot.snapshot_revision,
                    mapping_id=str(entry.mapping_id),
                    binding_id=entry.binding_id,
                    capability_kind=entry.capability_kind.value,
                    original_locator=entry.original_locator,
                    public_name=entry.public_name,
                )
                for entry in candidate.alias_entries
            ],
        )
    if candidate.migrations:
        await session.execute(
            text(INSERT_MIGRATION),
            [
                scope_parameters(
                    scope,
                    from_mapping_id=str(record.from_mapping_id),
                    to_mapping_id=str(record.to_mapping_id),
                    reason=record.reason,
                    approval_evidence=record.approval_evidence,
                    effective_snapshot_revision=record.effective_snapshot_revision,
                    created_at=snapshot.created_at,
                )
                for record in candidate.migrations
            ],
        )


async def insert_overlay(
    session: AsyncSession, scope: CallerScope, overlay: RouteAvailabilityOverlay
) -> None:
    await session.execute(
        text(INSERT_OVERLAY),
        scope_parameters(
            scope,
            snapshot_revision=overlay.snapshot_revision,
            overlay_revision=overlay.overlay_revision,
            overlay_digest=overlay.overlay_digest,
            basis_digest=overlay.basis_digest,
            mapping_count=overlay.mapping_count,
            created_at=overlay.created_at,
        ),
    )
    if overlay.entries:
        await session.execute(
            text(INSERT_ENTRY),
            [
                scope_parameters(
                    scope,
                    snapshot_revision=overlay.snapshot_revision,
                    overlay_revision=overlay.overlay_revision,
                    mapping_id=str(entry.mapping_id),
                    available=entry.available,
                    reason=entry.reason.value if entry.reason is not None else None,
                    binding_control_revision=entry.binding_control_revision,
                    trust_view_revision=entry.trust_view_revision,
                    health_revision=entry.health_revision,
                    observed_at=entry.observed_at,
                    retry_after=entry.retry_after,
                )
                for entry in overlay.entries
            ],
        )


@dataclass(frozen=True, slots=True)
class HeadAdvance:
    head: ViewHead | None
    snapshot: CapabilitySnapshot
    overlay: RouteAvailabilityOverlay
    actor: str
    updated_at: datetime


async def advance_head(session: AsyncSession, scope: CallerScope, advance: HeadAdvance) -> ViewHead:
    """以 CAS 递增 head_epoch；首次发布插入唯一 head 行。"""

    head = advance.head
    snapshot = advance.snapshot
    overlay = advance.overlay
    updated_at = advance.updated_at
    epoch = 1 if head is None else head.head_epoch + 1
    head_view = ViewHead(
        workspace_id=scope.workspace_id,
        head_epoch=epoch,
        snapshot_revision=snapshot.snapshot_revision,
        snapshot_digest=snapshot.snapshot_digest,
        overlay_revision=overlay.overlay_revision,
        overlay_digest=overlay.overlay_digest,
        basis_digest=overlay.basis_digest,
        updated_at=updated_at,
        updated_by=advance.actor,
    )
    parameters = scope_parameters(
        scope,
        head_epoch=epoch,
        snapshot_revision=snapshot.snapshot_revision,
        snapshot_digest=snapshot.snapshot_digest,
        overlay_revision=overlay.overlay_revision,
        overlay_digest=overlay.overlay_digest,
        basis_digest=overlay.basis_digest,
        updated_at=updated_at,
        updated_by=advance.actor,
    )
    if head is None:
        await session.execute(text(INSERT_HEAD), parameters)
        return head_view
    result = await session.execute(
        text(UPDATE_HEAD), parameters | {"expected_head_epoch": head.head_epoch}
    )
    if cast_rowcount(result) != 1:
        raise ExpectedBaseMismatch("head epoch changed while publishing")
    return head_view


def cast_rowcount(result: Any) -> int:
    return int(getattr(result, "rowcount", 0))


def ensure_migration_base(candidate: SnapshotCandidate, snapshot_revision: int) -> None:
    for record in candidate.migrations:
        if record.effective_snapshot_revision != snapshot_revision:
            raise ExpectedBaseMismatch("migration records were built for another snapshot base")


def validate_overlay(snapshot: CapabilitySnapshot, overlay: RouteAvailabilityOverlay) -> None:
    validate_overlay_completeness(snapshot, overlay)
