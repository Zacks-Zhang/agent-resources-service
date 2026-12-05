"""数据库行到领域模型的映射；行值类型不符视为数据损坏并显式失败。"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ars.domains.memory.domain.enums import (
    ActorKind,
    ChangeType,
    ExternalCleanup,
    ItemKind,
    ItemStatus,
    ProvenanceKind,
    Resolution,
    RevisionState,
    Sensitivity,
    SpaceStatus,
    TaskKind,
    TaskStatus,
)
from ars.domains.memory.domain.models import (
    Episode,
    ItemDetail,
    MemoryItem,
    MemoryRevision,
    MemorySpace,
    Provenance,
    StoredResponse,
)
from ars.domains.memory.domain.scope import CallerScope, MemoryScopeRef
from ars.domains.memory.domain.tasks import ExportArtifact, MemoryTask

from ._session import (
    datetime_value,
    int_value,
    json_object_value,
    optional_datetime,
    optional_int,
    optional_text,
    optional_uuid,
    text_value,
    uuid_value,
)


def caller_of(row: Mapping[str, Any]) -> CallerScope:
    return CallerScope(text_value(row, "tenant_id"), text_value(row, "caller_id"))


def space_from_row(row: Mapping[str, Any]) -> MemorySpace:
    return MemorySpace(
        caller=caller_of(row),
        space_id=text_value(row, "space_id"),
        status=SpaceStatus(text_value(row, "status")),
        retention_days=optional_int(row, "retention_days"),
        revision=int_value(row, "revision"),
        created_at=datetime_value(row, "created_at"),
        updated_at=datetime_value(row, "updated_at"),
        forgotten_at=optional_datetime(row, "forgotten_at"),
    )


def episode_from_row(row: Mapping[str, Any]) -> Episode:
    return Episode(
        caller=caller_of(row),
        space_id=text_value(row, "space_id"),
        episode_id=uuid_value(row, "episode_id"),
        actor_kind=ActorKind(text_value(row, "actor_kind")),
        actor_ref=text_value(row, "actor_ref"),
        occurred_at=datetime_value(row, "occurred_at"),
        observed_at=datetime_value(row, "observed_at"),
        source_ref=text_value(row, "source_ref"),
        sensitivity=Sensitivity(text_value(row, "sensitivity")),
        content=text_value(row, "content"),
        content_digest=text_value(row, "content_digest"),
        created_at=datetime_value(row, "created_at"),
    )


def item_from_row(row: Mapping[str, Any]) -> MemoryItem:
    return MemoryItem(
        caller=caller_of(row),
        space_id=text_value(row, "space_id"),
        item_id=uuid_value(row, "item_id"),
        kind=ItemKind(text_value(row, "kind")),
        content=text_value(row, "content"),
        scope=MemoryScopeRef(
            user_issuer=optional_text(row, "user_issuer"),
            user_subject=optional_text(row, "user_subject"),
            agent_issuer=optional_text(row, "agent_issuer"),
            agent_id=optional_text(row, "agent_id"),
            session_issuer=optional_text(row, "session_issuer"),
            session_id=optional_text(row, "session_id"),
            session_epoch=optional_text(row, "session_epoch"),
        ),
        valid_from=datetime_value(row, "valid_from"),
        valid_until=optional_datetime(row, "valid_until"),
        importance=int_value(row, "importance"),
        status=ItemStatus(text_value(row, "status")),
        revision=int_value(row, "current_revision"),
        observed_at=datetime_value(row, "observed_at"),
        created_at=datetime_value(row, "created_at"),
        updated_at=datetime_value(row, "updated_at"),
        tombstoned_at=optional_datetime(row, "tombstoned_at"),
    )


def provenance_from_row(row: Mapping[str, Any]) -> Provenance:
    return Provenance(
        provenance_id=uuid_value(row, "provenance_id"),
        source_kind=ProvenanceKind(text_value(row, "source_kind")),
        source_ref=text_value(row, "source_ref"),
        episode_id=optional_uuid(row, "episode_id"),
    )


def detail_from_rows(
    item_row: Mapping[str, Any], provenance_rows: list[Mapping[str, Any]]
) -> ItemDetail:
    return ItemDetail(
        item=item_from_row(item_row),
        provenance=tuple(provenance_from_row(row) for row in provenance_rows),
    )


def revision_from_row(row: Mapping[str, Any]) -> MemoryRevision:
    return MemoryRevision(
        caller=caller_of(row),
        space_id=text_value(row, "space_id"),
        item_id=uuid_value(row, "item_id"),
        revision=int_value(row, "revision"),
        parent_revision=optional_int(row, "parent_revision"),
        change_type=ChangeType(text_value(row, "change_type")),
        state=RevisionState(text_value(row, "state")),
        resolution=Resolution(text_value(row, "resolution")),
        content=text_value(row, "content"),
        valid_from=datetime_value(row, "valid_from"),
        valid_until=optional_datetime(row, "valid_until"),
        importance=int_value(row, "importance"),
        item_status=ItemStatus(text_value(row, "item_status")),
        reason=text_value(row, "reason"),
        actor_ref=text_value(row, "actor_ref"),
        created_at=datetime_value(row, "created_at"),
    )


def task_from_row(row: Mapping[str, Any]) -> MemoryTask:
    return MemoryTask(
        caller=caller_of(row),
        space_id=text_value(row, "space_id"),
        task_id=uuid_value(row, "task_id"),
        kind=TaskKind(text_value(row, "kind")),
        status=TaskStatus(text_value(row, "status")),
        request_hash=text_value(row, "request_hash"),
        owner_digest=text_value(row, "owner_digest"),
        authz_context_hash=text_value(row, "authz_context_hash"),
        attempt=int_value(row, "attempt"),
        deadline_at=datetime_value(row, "deadline_at"),
        lease_owner=optional_text(row, "lease_owner"),
        lease_epoch=int_value(row, "lease_epoch"),
        fencing_epoch=int_value(row, "fencing_epoch"),
        acquired_at=optional_datetime(row, "acquired_at"),
        lease_expires_at=optional_datetime(row, "lease_expires_at"),
        heartbeat_at=optional_datetime(row, "heartbeat_at"),
        started_at=optional_datetime(row, "started_at"),
        finished_at=optional_datetime(row, "finished_at"),
        external_cleanup=ExternalCleanup(text_value(row, "external_cleanup")),
        result_ref=optional_text(row, "result_ref"),
        error_code=optional_text(row, "error_code"),
        max_items=optional_int(row, "max_items"),
        created_at=datetime_value(row, "created_at"),
        updated_at=datetime_value(row, "updated_at"),
    )


def export_from_row(row: Mapping[str, Any]) -> ExportArtifact:
    return ExportArtifact(
        caller=caller_of(row),
        space_id=text_value(row, "space_id"),
        task_id=uuid_value(row, "task_id"),
        document=json_object_value(row, "document"),
        byte_size=int_value(row, "byte_size"),
        created_at=datetime_value(row, "created_at"),
    )


def stored_response_from_row(row: Mapping[str, Any]) -> StoredResponse:
    return StoredResponse(
        operation=text_value(row, "operation"),
        idempotency_key=text_value(row, "idempotency_key"),
        request_hash=text_value(row, "request_hash"),
        status_code=int_value(row, "response_status"),
        body=json_object_value(row, "response_body"),
        principal_digest=text_value(row, "principal_digest"),
        space_id=text_value(row, "space_id"),
    )
