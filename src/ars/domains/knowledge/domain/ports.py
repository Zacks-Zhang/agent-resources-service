"""知识库域端口：时钟、PostgreSQL 仓储、全文检索、对象存储、outbox 与幂等存储。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from .events import EventDraft
from .idempotency import StoredResponse
from .models import Chunk, Document, DocumentVersion, IndexRevision, KnowledgeBase
from .retrieval import ChunkHit, RetrievalQuery, RetrievalRecord, VersionCheck
from .scope import CallerScope
from .tasks import KnowledgeTask
from .upload import UploadSession

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 100


@dataclass(frozen=True, slots=True)
class ListRequest:
    """有界 keyset 列表：按 id 升序，after 为上一页末尾 id。"""

    kb_id: UUID | None = None
    limit: int = DEFAULT_PAGE_SIZE
    after: UUID | None = None

    def __post_init__(self) -> None:
        if self.kb_id is not None and not isinstance(self.kb_id, UUID):
            raise TypeError("kb_id must be a UUID or null")
        if isinstance(self.limit, bool) or not 1 <= self.limit <= MAX_PAGE_SIZE:
            raise ValueError(f"limit must be between 1 and {MAX_PAGE_SIZE}")
        if self.after is not None and not isinstance(self.after, UUID):
            raise TypeError("after must be a UUID or null")


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime: ...


@dataclass(frozen=True, slots=True)
class StoredObject:
    data: bytes
    content_type: str


@runtime_checkable
class ObjectStore(Protocol):
    """对象存储端口：key 由服务端生成；预签名 URL 短期且绑定单一 key 与 PUT 方法。"""

    def presign_put(self, *, key: str, content_type: str, expires_in: int) -> str: ...

    async def put(self, *, key: str, content: bytes, content_type: str) -> None: ...

    async def get(self, *, key: str, max_bytes: int) -> StoredObject: ...

    async def delete(self, *, key: str) -> str: ...


@runtime_checkable
class KnowledgeBaseRepository(Protocol):
    async def get(self, scope: CallerScope, kb_id: UUID) -> KnowledgeBase | None: ...

    async def get_for_update(self, scope: CallerScope, kb_id: UUID) -> KnowledgeBase | None: ...

    async def insert(self, kb: KnowledgeBase) -> None: ...

    async def update(self, kb: KnowledgeBase, *, expected_revision: int) -> None: ...

    async def list(self, scope: CallerScope, request: ListRequest) -> tuple[KnowledgeBase, ...]: ...


@runtime_checkable
class IndexRevisionRepository(Protocol):
    async def insert(self, revision: IndexRevision) -> None: ...

    async def get(
        self, scope: CallerScope, kb_id: UUID, index_revision: int
    ) -> IndexRevision | None: ...

    async def latest(self, scope: CallerScope, kb_id: UUID) -> IndexRevision | None: ...

    async def list(self, scope: CallerScope, kb_id: UUID) -> tuple[IndexRevision, ...]: ...

    async def set_status(
        self,
        scope: CallerScope,
        revision: IndexRevision,
        *,
        status: str,
        published_at: datetime | None,
    ) -> None: ...


@runtime_checkable
class DocumentRepository(Protocol):
    async def insert(self, document: Document) -> None: ...

    async def get(self, scope: CallerScope, document_id: UUID) -> Document | None: ...

    async def get_for_update(self, scope: CallerScope, document_id: UUID) -> Document | None: ...

    async def update(self, document: Document, *, expected_revision: int) -> None: ...

    async def list(self, scope: CallerScope, request: ListRequest) -> tuple[Document, ...]: ...

    async def list_all_for_update(
        self, scope: CallerScope, kb_id: UUID
    ) -> tuple[Document, ...]: ...

    async def insert_version(self, version: DocumentVersion) -> None: ...

    async def get_version(self, scope: CallerScope, version_id: UUID) -> DocumentVersion | None: ...

    async def list_versions(
        self, scope: CallerScope, document_id: UUID
    ) -> tuple[DocumentVersion, ...]: ...

    async def set_parse_status(
        self, scope: CallerScope, version_id: UUID, *, status: str
    ) -> None: ...


@runtime_checkable
class ChunkRepository(Protocol):
    async def insert_many(self, scope: CallerScope, chunks: tuple[Chunk, ...]) -> int: ...

    async def get(self, scope: CallerScope, chunk_id: UUID) -> Chunk | None: ...

    async def list_for_document(
        self, scope: CallerScope, document_id: UUID, *, index_revision: int
    ) -> tuple[Chunk, ...]: ...

    async def delete_for_documents(
        self, scope: CallerScope, document_ids: tuple[UUID, ...], *, index_revision: int | None
    ) -> int: ...


@runtime_checkable
class SearchRepository(Protocol):
    async def search(self, scope: CallerScope, request: RetrievalQuery) -> tuple[ChunkHit, ...]: ...

    async def visible_version_ids(
        self, scope: CallerScope, check: VersionCheck
    ) -> tuple[UUID, ...]: ...


@runtime_checkable
class RetrievalRecordRepository(Protocol):
    async def insert(self, record: RetrievalRecord) -> None: ...


@runtime_checkable
class UploadSessionRepository(Protocol):
    async def insert(self, session: UploadSession) -> None: ...

    async def get(self, scope: CallerScope, upload_session_id: UUID) -> UploadSession | None: ...

    async def get_for_update(
        self, scope: CallerScope, upload_session_id: UUID
    ) -> UploadSession | None: ...

    async def complete(self, session: UploadSession) -> None: ...


@runtime_checkable
class TaskRepository(Protocol):
    async def insert(self, task: KnowledgeTask) -> None: ...

    async def get(self, scope: CallerScope, task_id: UUID) -> KnowledgeTask | None: ...

    async def claim(
        self,
        scope: CallerScope,
        task_id: UUID,
        *,
        owner: str,
        now: datetime,
        lease_seconds: int = 60,
    ) -> KnowledgeTask | None: ...

    async def save(
        self,
        scope: CallerScope,
        task: KnowledgeTask,
        *,
        owner: str,
    ) -> None: ...


@runtime_checkable
class EventOutbox(Protocol):
    async def append(self, draft: EventDraft) -> int: ...


@runtime_checkable
class IdempotencyStore(Protocol):
    async def get(
        self, scope: CallerScope, *, operation: str, idempotency_key: str, principal_digest: str
    ) -> StoredResponse | None: ...

    async def lock(
        self, scope: CallerScope, *, operation: str, idempotency_key: str, principal_digest: str
    ) -> None: ...

    async def put(self, scope: CallerScope, record: StoredResponse) -> None: ...

    async def delete_for_documents(
        self, scope: CallerScope, document_ids: tuple[UUID, ...]
    ) -> int: ...
