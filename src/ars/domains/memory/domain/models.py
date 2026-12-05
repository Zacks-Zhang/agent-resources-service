"""手工记忆域的不可变模型；枚举定义在 enums.py 并在此重导出。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import KW_ONLY, dataclass
from datetime import datetime
from uuid import UUID

from ars.kernel.events.models import digest

from ._validation import (
    ensure_aware,
    ensure_bounded,
    ensure_digest,
    ensure_identifier,
    ensure_json_object,
    ensure_nonempty,
    ensure_optional_aware,
    ensure_positive,
    ensure_text,
    require_instance,
)
from .enums import (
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
from .scope import CallerScope, MemoryScopeRef
from .tasks import ExportArtifact, MemoryTask


@dataclass(frozen=True, slots=True)
class MemorySpace:
    caller: CallerScope
    space_id: str
    status: SpaceStatus
    retention_days: int | None
    revision: int
    created_at: datetime
    updated_at: datetime
    forgotten_at: datetime | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.status, SpaceStatus, "status")
        if self.retention_days is not None:
            ensure_bounded(self.retention_days, "retention_days", minimum=1, maximum=36500)
        ensure_positive(self.revision, "revision")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")
        ensure_optional_aware(self.forgotten_at, "forgotten_at")
        if (self.status == SpaceStatus.FORGOTTEN) != (self.forgotten_at is not None):
            raise ValueError("forgotten_at must be set exactly when the space is forgotten")


@dataclass(frozen=True, slots=True)
class Episode:
    caller: CallerScope
    space_id: str
    episode_id: UUID
    actor_kind: ActorKind
    actor_ref: str
    occurred_at: datetime
    observed_at: datetime
    source_ref: str
    sensitivity: Sensitivity
    content: str
    content_digest: str
    created_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.episode_id, UUID, "episode_id")
        require_instance(self.actor_kind, ActorKind, "actor_kind")
        ensure_text(self.actor_ref, "actor_ref", limit=255)
        ensure_aware(self.occurred_at, "occurred_at")
        ensure_aware(self.observed_at, "observed_at")
        ensure_text(self.source_ref, "source_ref", limit=1024)
        require_instance(self.sensitivity, Sensitivity, "sensitivity")
        ensure_text(self.content, "content", limit=16384)
        ensure_digest(self.content_digest, "content_digest")
        if self.content_digest != digest({"content": self.content}):
            raise ValueError("content_digest does not match content")
        ensure_aware(self.created_at, "created_at")


@dataclass(frozen=True, slots=True)
class Provenance:
    provenance_id: UUID
    source_kind: ProvenanceKind
    source_ref: str
    episode_id: UUID | None

    def __post_init__(self) -> None:
        require_instance(self.provenance_id, UUID, "provenance_id")
        require_instance(self.source_kind, ProvenanceKind, "source_kind")
        ensure_text(self.source_ref, "source_ref")
        if self.episode_id is not None:
            require_instance(self.episode_id, UUID, "episode_id")
        if (self.source_kind == ProvenanceKind.EPISODE) != (self.episode_id is not None):
            raise ValueError("episode_id must be set exactly for episode provenance")


@dataclass(frozen=True, slots=True)
class MemoryItem:
    caller: CallerScope
    space_id: str
    item_id: UUID
    kind: ItemKind
    content: str
    scope: MemoryScopeRef
    valid_from: datetime
    valid_until: datetime | None
    importance: int
    status: ItemStatus
    revision: int
    observed_at: datetime
    created_at: datetime
    updated_at: datetime
    tombstoned_at: datetime | None = None

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.item_id, UUID, "item_id")
        require_instance(self.kind, ItemKind, "kind")
        ensure_text(self.content, "content", limit=16384)
        require_instance(self.scope, MemoryScopeRef, "scope")
        _ensure_valid_window(self.valid_from, self.valid_until)
        ensure_bounded(self.importance, "importance", minimum=0, maximum=100)
        require_instance(self.status, ItemStatus, "status")
        ensure_positive(self.revision, "revision")
        ensure_aware(self.observed_at, "observed_at")
        ensure_aware(self.created_at, "created_at")
        ensure_aware(self.updated_at, "updated_at")
        ensure_optional_aware(self.tombstoned_at, "tombstoned_at")
        if (self.status == ItemStatus.FORGOTTEN) != (self.tombstoned_at is not None):
            raise ValueError("tombstoned_at must be set exactly when the item is forgotten")


@dataclass(frozen=True, slots=True)
class ItemDetail:
    item: MemoryItem
    provenance: tuple[Provenance, ...]

    def __post_init__(self) -> None:
        require_instance(self.item, MemoryItem, "item")
        provenance = tuple(self.provenance)
        for entry in provenance:
            require_instance(entry, Provenance, "provenance entry")
        object.__setattr__(self, "provenance", provenance)


@dataclass(frozen=True, slots=True)
class MemoryRevision:
    caller: CallerScope
    space_id: str
    item_id: UUID
    revision: int
    parent_revision: int | None
    change_type: ChangeType
    state: RevisionState
    resolution: Resolution
    content: str
    valid_from: datetime
    valid_until: datetime | None
    importance: int
    item_status: ItemStatus
    reason: str
    actor_ref: str
    created_at: datetime

    def __post_init__(self) -> None:
        require_instance(self.caller, CallerScope, "caller")
        ensure_identifier(self.space_id, "space_id")
        require_instance(self.item_id, UUID, "item_id")
        ensure_positive(self.revision, "revision")
        if self.parent_revision is not None:
            ensure_positive(self.parent_revision, "parent_revision")
        require_instance(self.change_type, ChangeType, "change_type")
        require_instance(self.state, RevisionState, "state")
        require_instance(self.resolution, Resolution, "resolution")
        _ensure_resolution(self.state, self.resolution)
        ensure_text(self.content, "content", limit=16384)
        _ensure_valid_window(self.valid_from, self.valid_until)
        ensure_bounded(self.importance, "importance", minimum=0, maximum=100)
        require_instance(self.item_status, ItemStatus, "item_status")
        ensure_text(self.reason, "reason", limit=512)
        ensure_text(self.actor_ref, "actor_ref", limit=255)
        ensure_aware(self.created_at, "created_at")


@dataclass(frozen=True, slots=True)
class SearchQuery:
    space_id: str
    _: KW_ONLY
    as_of: datetime | None
    valid_only: bool
    top_k: int
    query: str | None
    kind: ItemKind | None

    def __post_init__(self) -> None:
        ensure_identifier(self.space_id, "space_id")
        if not isinstance(self.valid_only, bool):
            raise TypeError("valid_only must be a boolean")
        if self.valid_only != (self.as_of is not None):
            raise ValueError("as_of must be set exactly when valid_only is true")
        ensure_optional_aware(self.as_of, "as_of")
        ensure_bounded(self.top_k, "top_k", minimum=1, maximum=100)
        if self.query is not None:
            ensure_text(self.query, "query", limit=1024)
            if not self.query.strip():
                raise ValueError("query must not be blank")
        if self.kind is not None:
            require_instance(self.kind, ItemKind, "kind")

    def cache_identity(self) -> dict[str, object]:
        return {
            "space_id": self.space_id,
            "as_of": self.as_of.isoformat() if self.as_of else None,
            "valid_only": self.valid_only,
            "top_k": self.top_k,
            "query": self.query,
            "kind": self.kind.value if self.kind else None,
        }


@dataclass(frozen=True, slots=True)
class SearchPage:
    space_id: str
    space_revision: int
    items: tuple[MemoryItem, ...]

    def __post_init__(self) -> None:
        ensure_identifier(self.space_id, "space_id")
        ensure_positive(self.space_revision, "space_revision")
        items = tuple(self.items)
        for item in items:
            require_instance(item, MemoryItem, "search item")
        object.__setattr__(self, "items", items)


@dataclass(frozen=True, slots=True)
class StoredResponse:
    operation: str
    idempotency_key: str
    request_hash: str
    status_code: int
    body: Mapping[str, object]
    principal_digest: str
    space_id: str

    def __post_init__(self) -> None:
        ensure_nonempty(self.operation, "operation")
        ensure_nonempty(self.idempotency_key, "idempotency_key")
        ensure_digest(self.request_hash, "request_hash")
        ensure_bounded(self.status_code, "status_code", minimum=100, maximum=599)
        object.__setattr__(self, "body", ensure_json_object(self.body, "body"))
        ensure_digest(self.principal_digest, "principal_digest")
        ensure_identifier(self.space_id, "space_id")


def _ensure_valid_window(valid_from: datetime, valid_until: datetime | None) -> None:
    ensure_aware(valid_from, "valid_from")
    if valid_until is not None:
        ensure_aware(valid_until, "valid_until")
        if valid_until <= valid_from:
            raise ValueError("valid_until must be after valid_from")


def _ensure_resolution(state: RevisionState, resolution: Resolution) -> None:
    if state == RevisionState.COMPETING:
        return
    if resolution != Resolution.ACCEPTED:
        raise ValueError("current and superseded revisions must be accepted")


__all__ = [
    "ActorKind",
    "ChangeType",
    "Episode",
    "ExportArtifact",
    "ExternalCleanup",
    "ItemDetail",
    "ItemKind",
    "ItemStatus",
    "MemoryItem",
    "MemoryRevision",
    "MemorySpace",
    "MemoryTask",
    "Provenance",
    "ProvenanceKind",
    "Resolution",
    "RevisionState",
    "SearchPage",
    "SearchQuery",
    "Sensitivity",
    "SpaceStatus",
    "StoredResponse",
    "TaskKind",
    "TaskStatus",
]
