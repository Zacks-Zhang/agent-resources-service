"""PostgreSQL 工作单元：同一 AsyncSession 绑定全部仓储，事务边界由 caller_transaction 决定。"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.knowledge.domain.idempotency import StoredResponse
from ars.domains.knowledge.domain.scope import CallerScope

from ._session import caller_transaction
from .bases import PostgresKnowledgeBaseRepository
from .chunks import PostgresChunkRepository
from .documents import PostgresDocumentRepository
from .events import PostgresEventOutbox
from .idempotency import PostgresIdempotencyStore
from .index_revisions import PostgresIndexRevisionRepository
from .records import PostgresRetrievalRecordRepository
from .search import PostgresSearchRepository
from .tasks import PostgresTaskRepository
from .uploads import PostgresUploadSessionRepository


@dataclass(slots=True)
class PostgresKnowledgeSession:
    """同一事务内的仓储束；仓储绝不自行提交或回滚。"""

    session: AsyncSession
    bases: PostgresKnowledgeBaseRepository = field(init=False)
    index_revisions: PostgresIndexRevisionRepository = field(init=False)
    documents: PostgresDocumentRepository = field(init=False)
    chunks: PostgresChunkRepository = field(init=False)
    search: PostgresSearchRepository = field(init=False)
    records: PostgresRetrievalRecordRepository = field(init=False)
    uploads: PostgresUploadSessionRepository = field(init=False)
    tasks: PostgresTaskRepository = field(init=False)
    events: PostgresEventOutbox = field(init=False)
    idempotency: PostgresIdempotencyStore = field(init=False)

    def __post_init__(self) -> None:
        self.bases = PostgresKnowledgeBaseRepository(self.session)
        self.index_revisions = PostgresIndexRevisionRepository(self.session)
        self.documents = PostgresDocumentRepository(self.session)
        self.chunks = PostgresChunkRepository(self.session)
        self.search = PostgresSearchRepository(self.session)
        self.records = PostgresRetrievalRecordRepository(self.session)
        self.uploads = PostgresUploadSessionRepository(self.session)
        self.tasks = PostgresTaskRepository(self.session)
        self.events = PostgresEventOutbox(self.session)
        self.idempotency = PostgresIdempotencyStore(self.session)

    async def put_with_documents(
        self, scope: CallerScope, record: StoredResponse, *, document_ids: tuple[UUID, ...]
    ) -> None:
        """幂等副本登记涉及的文档；删除文档时按 document_ids 重叠清除这些副本。"""

        await self.idempotency.put_with_documents(scope, record, document_ids=document_ids)


class PostgresKnowledgeUnitOfWork:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    def __call__(self, scope: CallerScope) -> AbstractAsyncContextManager[PostgresKnowledgeSession]:
        return self._open(scope)

    @asynccontextmanager
    async def _open(self, scope: CallerScope) -> AsyncGenerator[PostgresKnowledgeSession]:
        async with caller_transaction(self._factory, scope) as session:
            yield PostgresKnowledgeSession(session)
