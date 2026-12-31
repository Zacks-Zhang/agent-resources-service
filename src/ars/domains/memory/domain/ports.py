"""手工记忆域端口：时钟、存储、缓存与外部清理。"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from .events import EventDraft
from .models import (
    Episode,
    ExportArtifact,
    ExternalCleanup,
    ItemDetail,
    MemoryItem,
    MemoryRevision,
    MemorySpace,
    Provenance,
    Resolution,
    RevisionState,
    SearchPage,
    SearchQuery,
    StoredResponse,
)
from .scope import CallerScope, MemoryScopeRef, NarrowedScope
from .task_authorization import TaskAuthorizationBinding
from .tasks import MemoryTask, ReconciliationLease

TaskResult = MemoryTask | None


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime: ...


@runtime_checkable
class SpaceRepository(Protocol):
    async def get(self, scope: CallerScope, space_id: str) -> MemorySpace | None: ...

    async def lock_identity(self, scope: CallerScope, space_id: str) -> None: ...

    async def get_for_update(self, scope: CallerScope, space_id: str) -> MemorySpace | None: ...

    async def insert(self, space: MemorySpace) -> None: ...

    async def update(self, space: MemorySpace, *, expected_revision: int) -> None: ...


@runtime_checkable
class EpisodeRepository(Protocol):
    async def insert(self, episode: Episode) -> None: ...

    async def get(self, scope: CallerScope, episode_id: UUID) -> Episode | None: ...


@runtime_checkable
class ItemRepository(Protocol):
    async def insert(self, item: MemoryItem, provenance: Sequence[Provenance]) -> None: ...

    async def get(
        self, scope: CallerScope, item_id: UUID, *, visibility: MemoryScopeRef
    ) -> ItemDetail | None: ...

    async def get_for_update(
        self, scope: CallerScope, item_id: UUID, *, visibility: MemoryScopeRef
    ) -> MemoryItem | None: ...

    async def update(self, item: MemoryItem, *, expected_revision: int) -> None: ...

    async def list_active_for_update(
        self, scope: CallerScope, space_id: str
    ) -> tuple[MemoryItem, ...]: ...

    async def list_unforgotten_for_update(
        self, scope: CallerScope, space_id: str
    ) -> tuple[MemoryItem, ...]: ...

    async def provenance_for_items(
        self, scope: CallerScope, item_ids: Sequence[UUID]
    ) -> Mapping[UUID, tuple[Provenance, ...]]: ...


@runtime_checkable
class RevisionRepository(Protocol):
    async def insert(self, revision: MemoryRevision) -> None: ...

    async def list_page(
        self, scope: CallerScope, item_id: UUID, *, after_revision: int, page_size: int
    ) -> tuple[MemoryRevision, ...]: ...

    async def first(self, scope: CallerScope, item_id: UUID) -> MemoryRevision | None: ...

    async def get(
        self, scope: CallerScope, item_id: UUID, revision: int
    ) -> MemoryRevision | None: ...

    async def update_state(
        self,
        scope: CallerScope,
        item_id: UUID,
        revision: int,
        *,
        state: RevisionState,
        resolution: Resolution,
    ) -> None: ...

    async def next_revision(self, scope: CallerScope, item_id: UUID) -> int: ...

    async def revisions_for_items(
        self, scope: CallerScope, item_ids: Sequence[UUID]
    ) -> Mapping[UUID, tuple[MemoryRevision, ...]]: ...


@runtime_checkable
class SearchRepository(Protocol):
    async def space_revision_for_share(self, scope: CallerScope, space_id: str) -> int | None: ...

    async def search(
        self, narrowed: NarrowedScope, query: SearchQuery, *, now: datetime
    ) -> tuple[MemoryItem, ...]: ...


@runtime_checkable
class TaskRepository(Protocol):
    async def insert(self, task: MemoryTask) -> None: ...

    async def get(self, scope: CallerScope, task_id: UUID) -> MemoryTask | None: ...

    async def latest_forget(self, scope: CallerScope, space_id: str) -> MemoryTask | None: ...

    async def claim(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> MemoryTask | None: ...

    async def renew(
        self,
        scope: CallerScope,
        task: MemoryTask,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> MemoryTask: ...

    async def finish(self, scope: CallerScope, task: MemoryTask, *, owner: str) -> TaskResult: ...

    async def claim_reconciliation(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> ReconciliationLease | None: ...

    async def renew_reconciliation(
        self,
        scope: CallerScope,
        lease: ReconciliationLease,
        *,
        owner: str,
        now: datetime | Callable[[], datetime],
        lease_seconds: int = 60,
    ) -> ReconciliationLease: ...

    async def finish_reconciliation(
        self,
        scope: CallerScope,
        lease: ReconciliationLease,
        *,
        owner: str,
        now: datetime,
        external_cleanup: ExternalCleanup,
    ) -> MemoryTask: ...

    async def set_external_cleanup(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        external_cleanup: ExternalCleanup,
        now: datetime,
    ) -> None: ...

    async def list_reconcilable(
        self, scope: CallerScope, space_id: str
    ) -> tuple[MemoryTask, ...]: ...


@runtime_checkable
class TaskAuthorizationRepository(Protocol):
    async def insert(self, binding: TaskAuthorizationBinding) -> None: ...

    async def get(self, scope: CallerScope, task_id: UUID) -> TaskAuthorizationBinding | None: ...

    async def require(self, scope: CallerScope, task_id: UUID) -> TaskAuthorizationBinding: ...


@runtime_checkable
class ExportRepository(Protocol):
    async def insert(self, artifact: ExportArtifact) -> None: ...

    async def get(self, scope: CallerScope, task_id: UUID) -> ExportArtifact | None: ...

    async def delete_space(self, scope: CallerScope, space_id: str) -> int: ...


@runtime_checkable
class EventOutbox(Protocol):
    async def append(self, draft: EventDraft) -> int: ...


@runtime_checkable
class IdempotencyStore(Protocol):
    async def get(
        self,
        scope: CallerScope,
        *,
        operation: str,
        idempotency_key: str,
        principal_digest: str,
    ) -> StoredResponse | None: ...

    async def lock(
        self,
        scope: CallerScope,
        *,
        operation: str,
        idempotency_key: str,
        principal_digest: str,
    ) -> None: ...

    async def put(self, scope: CallerScope, record: StoredResponse) -> None: ...

    async def delete_space(self, scope: CallerScope, space_id: str) -> int: ...


@runtime_checkable
class ExternalCleanupPort(Protocol):
    async def forget(
        self, scope: CallerScope, *, space_id: str, item_ids: Sequence[UUID]
    ) -> ExternalCleanup: ...


@runtime_checkable
class SearchCache(Protocol):
    def get(self, key: str) -> SearchPage | None: ...

    def put(self, key: str, page: SearchPage) -> None: ...

    def invalidate_space(self, scope: CallerScope, space_id: str) -> int: ...
